//! The `gcs` disk against the HTTP client's fake: the exact requests of the
//! JSON API, the service account's token exchange and its cache, the metadata
//! server, what a status means, and V4 signed URLs checked against Google's
//! published vector.

use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::foundation::ApplicationBuilder;
use laravel::http::Method;
use laravel::http::client::{self, FakeResponse, Request};
use laravel::stream::TryStreamExt as _;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_gcs::GoogleCloudStorageServiceProvider;
use laravel_gcs::storage::{self, Disk, Metadata, NotFound};
use rsa::pkcs1v15::Signature;
use rsa::signature::Verifier as _;
use sha2::{Digest as _, Sha256};

mod support;
use support::{EMAIL, KEY, TOKEN_URI};
/// fake-gcs-server's address, as a local emulator would have it.
const EMULATOR: &str = "http://127.0.0.1:4443";
const OBJECTS: &str = "http://127.0.0.1:4443/storage/v1/b/example-bucket/o";
const METADATA: &str = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default";
const NOW: &str = "2026-12-02T10:00:00Z";

/// An application with no settings of its own beyond the test's.
fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(GoogleCloudStorageServiceProvider);
        })
}

/// A disk on the emulator under a prefix, written untidily, authenticated
/// by the key.
fn with_key() -> Application {
    configure()
        .with_env("FILESYSTEM_DISK", "gcs")
        .with_env("GOOGLE_CLOUD_STORAGE_BUCKET", "example-bucket")
        .with_env("GOOGLE_CLOUD_STORAGE_PATH_PREFIX", "/app-1/")
        .with_env("GOOGLE_CLOUD_STORAGE_API_ENDPOINT", format!("{EMULATOR}/"))
        .with_env("GOOGLE_CLOUD_STORAGE_KEY_JSON", KEY.json.as_str())
        .create()
}

/// The same disk with no key, as on Compute Engine or GKE.
fn on_gke() -> Application {
    configure()
        .with_env("GOOGLE_CLOUD_STORAGE_BUCKET", "example-bucket")
        .with_env("GOOGLE_CLOUD_STORAGE_PATH_PREFIX", "app-1")
        .with_env("GOOGLE_CLOUD_STORAGE_API_ENDPOINT", EMULATOR)
        .with_env("GOOGLE_CLOUD_STORAGE_KEY_JSON", "")
        .create()
}

/// Google's own bucket, as its conformance vectors sign for.
fn conformance() -> Application {
    configure()
        .with_env("GOOGLE_CLOUD_STORAGE_BUCKET", "test-bucket")
        .with_env("GOOGLE_CLOUD_STORAGE_KEY_JSON", KEY.json.as_str())
        .create()
}

fn token(value: &str) -> FakeResponse {
    client::response().json(json!({ "access_token": value, "expires_in": 3600, "token_type": "Bearer" }))
}

fn at(app: &Application, time: &str) {
    app.travel_to(time.parse::<Timestamp>().unwrap());
}

async fn gcs() -> laravel::Result<Disk> {
    storage::disk("gcs").await
}

fn storage_requests(sent: &[Request]) -> Vec<&Request> {
    sent.iter()
        .filter(|request| request.url().starts_with(EMULATOR))
        .collect()
}

#[laravel::test(app = with_key)]
async fn a_write_trades_a_signed_jwt_for_a_token_and_uploads_the_bytes_in_one_request(
    app: Application,
) -> laravel::Result<()> {
    at(&app, NOW);
    let http = client::fake()
        .with(TOKEN_URI, token("token-1"))
        .with(
            &format!("{EMULATOR}/*"),
            json!({ "name": "app-1/journal/chart one.png" }),
        )
        .prevent_stray_requests();

    storage::default_disk()
        .await?
        .put("journal/./chart one.png", &b"\x89PNG"[..])
        .await?;

    let [exchange, upload]: [Request; 2] = http.sent().try_into().unwrap();
    assert_eq!(exchange.method(), Method::POST);
    assert_eq!(exchange.url(), TOKEN_URI);
    assert_eq!(
        exchange.data()["grant_type"],
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    );
    let assertion = exchange.data()["assertion"].as_str().unwrap().to_owned();
    let [header, claims, signature]: [&str; 3] = assertion.split('.').collect::<Vec<_>>().try_into().unwrap();
    let decode =
        |part: &str| serde_json::from_slice::<serde_json::Value>(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap();
    assert_eq!(
        decode(header),
        json!({ "alg": "RS256", "typ": "JWT", "kid": "ffffffffffffffffffffffffffffffffffffffff" })
    );
    let now = NOW.parse::<Timestamp>().unwrap().as_second();
    assert_eq!(
        decode(claims),
        json!({
            "iss": EMAIL,
            "scope": "https://www.googleapis.com/auth/devstorage.read_write",
            "aud": TOKEN_URI,
            "iat": now,
            "exp": now + 3600,
        })
    );
    KEY.verifier
        .verify(
            format!("{header}.{claims}").as_bytes(),
            &Signature::try_from(URL_SAFE_NO_PAD.decode(signature).unwrap().as_slice()).unwrap(),
        )
        .expect("the JWT is signed with the account's key");

    assert_eq!(upload.method(), Method::POST);
    assert_eq!(
        upload.url(),
        "http://127.0.0.1:4443/upload/storage/v1/b/example-bucket/o?uploadType=media&name=app-1%2Fjournal%2Fchart%20one.png"
    );
    assert_eq!(upload.header("authorization"), Some("Bearer token-1"));
    assert_eq!(upload.header("content-type"), Some("image/png"));
    assert_eq!(upload.body(), b"\x89PNG");

    Ok(())
}

#[laravel::test(app = with_key)]
async fn the_token_is_kept_until_a_minute_before_it_expires(app: Application) -> laravel::Result<()> {
    at(&app, NOW);
    let http = client::fake()
        .with(
            TOKEN_URI,
            client::sequence().push(token("token-1")).push(token("token-2")),
        )
        .with(&format!("{EMULATOR}/*"), json!({ "name": "app-1/a.txt", "size": "1" }))
        .prevent_stray_requests();
    let disk = gcs().await?;

    assert!(disk.exists("a.txt").await?);
    app.travel(3539.seconds());
    assert!(disk.exists("a.txt").await?);
    app.travel(1.second());
    assert!(gcs().await?.exists("a.txt").await?);

    let sent = http.sent();
    let tokens: Vec<_> = storage_requests(&sent)
        .iter()
        .map(|request| request.header("authorization").unwrap().to_owned())
        .collect();
    assert_eq!(tokens, ["Bearer token-1", "Bearer token-1", "Bearer token-2"]);
    assert_eq!(sent.iter().filter(|request| request.url() == TOKEN_URI).count(), 2);

    Ok(())
}

#[laravel::test(app = on_gke)]
async fn without_a_key_the_metadata_server_gives_the_token(app: Application) -> laravel::Result<()> {
    at(&app, NOW);
    let object = format!("{OBJECTS}/app-1%2Fnotes%2Fa.txt");
    let http = client::fake()
        .with(&format!("{METADATA}/token"), token("from-metadata"))
        .with(&format!("{object}?alt=media*"), "hello")
        .with(
            &object,
            json!({ "name": "app-1/notes/a.txt", "size": "5", "generation": "1765000000000001" }),
        )
        .prevent_stray_requests();

    assert_eq!(gcs().await?.get("notes/a.txt").await?, "hello");

    let [token_request, resource, read]: [Request; 3] = http.sent().try_into().unwrap();
    assert_eq!(token_request.method(), Method::GET);
    assert_eq!(token_request.url(), format!("{METADATA}/token"));
    assert_eq!(token_request.header("metadata-flavor"), Some("Google"));
    assert_eq!(resource.url(), object);
    // The read holds on to the version the resource described.
    assert_eq!(read.method(), Method::GET);
    assert_eq!(read.url(), format!("{object}?alt=media&generation=1765000000000001"));
    assert_eq!(read.header("authorization"), Some("Bearer from-metadata"));

    Ok(())
}

#[laravel::test(app = with_key)]
async fn a_404_means_missing_and_other_failures_stay_failures(app: Application) -> laravel::Result<()> {
    at(&app, NOW);
    let http = client::fake()
        .with(TOKEN_URI, token("token-1"))
        .with(&format!("{EMULATOR}/*"), |request: &Request| {
            if request.url().contains("missing") {
                client::response().status(404).json(json!({ "error": { "code": 404 } }))
            } else if request.url().contains("forbidden") {
                client::response().status(403)
            } else if request.url().contains("flaky") {
                client::response().status(503)
            } else {
                client::response().json(json!({ "name": "app-1/here.txt", "size": "4" }))
            }
        })
        .prevent_stray_requests();
    let disk = gcs().await?;

    let missing = disk.get("missing.txt").await.unwrap_err();
    assert_eq!(
        missing.downcast_ref::<NotFound>().map(NotFound::path),
        Some("missing.txt")
    );
    assert!(disk.metadata("missing.txt").await.unwrap_err().is::<NotFound>());
    assert!(disk.copy("missing.txt", "copy.txt").await.unwrap_err().is::<NotFound>());
    assert!(!disk.exists("missing.txt").await?);
    assert!(disk.exists("here.txt").await?);
    disk.delete("missing.txt").await?;

    let forbidden = disk.get("forbidden.txt").await.unwrap_err();
    assert!(!forbidden.is::<NotFound>());
    assert_eq!(
        forbidden.to_string(),
        "the gcs disk couldn't read `forbidden.txt`: the HTTP request to \
         http://127.0.0.1:4443/storage/v1/b/example-bucket/o/app-1%2Fforbidden.txt returned 403 Forbidden"
    );
    assert!(disk.put("missing/bucket.txt", "x").await.is_err());

    let attempts = |name: &str| {
        storage_requests(&http.sent())
            .iter()
            .filter(|request| request.url().contains(name))
            .count()
    };
    assert_eq!(attempts("forbidden"), 1, "a 403 is final");
    assert!(disk.exists("flaky.txt").await.is_err());
    assert_eq!(attempts("flaky"), 3, "a 503 is tried three times");

    Ok(())
}

#[laravel::test(app = with_key)]
async fn metadata_reads_the_objects_resource(app: Application) -> laravel::Result<()> {
    at(&app, NOW);
    let http = client::fake()
        .with(TOKEN_URI, token("token-1"))
        .with(
            &format!("{EMULATOR}/*"),
            json!({
                "name": "app-1/exports/day.csv",
                "size": "1234",
                "contentType": "text/csv",
                "updated": "2026-12-01T08:30:00.250Z",
            }),
        )
        .prevent_stray_requests();

    let metadata = gcs().await?.metadata("exports/day.csv").await?;

    assert_eq!(
        metadata,
        Metadata {
            size: 1234,
            content_type: Some("text/csv".into()),
            last_modified: Some(SystemTime::UNIX_EPOCH + Duration::from_millis(1_796_113_800_250)),
        }
    );
    let sent = http.sent();
    let [read] = storage_requests(&sent).try_into().unwrap();
    assert_eq!(read.method(), Method::GET);
    assert_eq!(read.url(), format!("{OBJECTS}/app-1%2Fexports%2Fday.csv"));

    Ok(())
}

#[laravel::test(app = with_key)]
async fn listing_follows_the_pages_and_skips_directory_markers(app: Application) -> laravel::Result<()> {
    at(&app, NOW);
    let http = client::fake()
        .with(TOKEN_URI, token("token-1"))
        .with(&format!("{EMULATOR}/*"), |request: &Request| {
            if request.url().contains("pageToken") {
                json!({ "items": [{ "name": "app-1/journal/b.png" }] })
            } else if request.url().contains("delimiter") {
                json!({
                    "items": [{ "name": "app-1/journal/" }, { "name": "app-1/journal/a.png" }],
                    "prefixes": ["app-1/journal/2026/"],
                    "nextPageToken": "page 2/2",
                })
            } else {
                json!({})
            }
        })
        .prevent_stray_requests();
    let disk = gcs().await?;

    let files: Vec<String> = disk.files("journal/").try_collect().await?;
    assert_eq!(files, ["journal/a.png", "journal/b.png"]);
    let everything: Vec<String> = disk.all_files("").try_collect().await?;
    assert_eq!(everything, Vec::<String>::new());

    let sent = http.sent();
    let urls: Vec<&str> = storage_requests(&sent).iter().map(|request| request.url()).collect();
    assert_eq!(
        urls,
        [
            format!("{OBJECTS}?prefix=app-1%2Fjournal%2F&delimiter=%2F"),
            format!("{OBJECTS}?prefix=app-1%2Fjournal%2F&delimiter=%2F&pageToken=page%202%2F2"),
            format!("{OBJECTS}?prefix=app-1%2F"),
        ]
    );

    Ok(())
}

#[laravel::test(app = with_key)]
async fn a_copy_resumes_its_rewrite_until_done(app: Application) -> laravel::Result<()> {
    at(&app, NOW);
    let http = client::fake()
        .with(TOKEN_URI, token("token-1"))
        .with(
            &format!("{EMULATOR}/*"),
            client::sequence()
                .push(json!({ "done": false, "rewriteToken": "token/1" }))
                .push(json!({ "done": true })),
        )
        .prevent_stray_requests();

    gcs().await?.copy("journal/a.png", "moved/a.png").await?;

    let sent = http.sent();
    let [first, second] = storage_requests(&sent).try_into().unwrap();
    let rewrite = format!("{OBJECTS}/app-1%2Fjournal%2Fa.png/rewriteTo/b/example-bucket/o/app-1%2Fmoved%2Fa.png");
    assert_eq!((first.method(), first.url()), (&Method::POST, rewrite.as_str()));
    assert_eq!(second.url(), format!("{rewrite}?rewriteToken=token%2F1"));
    assert_eq!(first.data(), json!({}));

    Ok(())
}

#[laravel::test(app = with_key)]
async fn paths_that_could_leave_the_prefix_are_refused_before_any_request(app: Application) -> laravel::Result<()> {
    at(&app, NOW);
    let http = client::fake();
    let disk = gcs().await?;

    for path in ["../app-2/a.txt", "/a.txt", "a\\b.txt", "", "./"] {
        assert!(disk.get(path).await.is_err(), "{path:?} is refused");
    }
    http.assert_nothing_sent();

    Ok(())
}

/// Google's conformance vector "Simple GET" (googleapis/conformance-tests,
/// `storage/v1/v4_signatures.json`), signed by its dummy account's key.
#[laravel::test(app = conformance)]
async fn a_signed_url_matches_googles_vector(app: Application) -> laravel::Result<()> {
    at(&app, "2019-02-01T09:00:00Z");
    let http = client::fake();
    let disk = gcs().await?;

    let url = disk.temporary_url("test-object", 10.seconds()).await?;

    // Google's vector "Simple GET" (googleapis/conformance-tests, `storage/v1/v4_signatures.json`): the URL up to its
    // signature, and a signature of its string to sign by the account's key.
    let (unsigned, signature) = url.split_once("&X-Goog-Signature=").unwrap();
    assert_eq!(
        unsigned,
        "https://storage.googleapis.com/test-bucket/test-object?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=\
         test-iam-credentials%40dummy-project-id.iam.gserviceaccount.com%2F20190201%2Fauto%2Fstorage%2Fgoog4_request\
         &X-Goog-Date=20190201T090000Z&X-Goog-Expires=10&X-Goog-SignedHeaders=host"
    );
    let query = unsigned.split_once('?').unwrap().1;
    let canonical =
        format!("GET\n/test-bucket/test-object\n{query}\nhost:storage.googleapis.com\n\nhost\nUNSIGNED-PAYLOAD");
    let string_to_sign = format!(
        "GOOG4-RSA-SHA256\n20190201T090000Z\n20190201/auto/storage/goog4_request\n{}",
        hex::encode(Sha256::digest(canonical))
    );
    KEY.verifier
        .verify(
            string_to_sign.as_bytes(),
            &Signature::try_from(hex::decode(signature).unwrap().as_slice()).unwrap(),
        )
        .expect("the URL is signed with the account's key");
    assert!(disk.temporary_url("test-object", 7.days()).await.is_ok());
    assert!(disk.temporary_url("test-object", 7.days().seconds(1)).await.is_err());
    assert!(disk.temporary_url("test-object", 0.seconds()).await.is_err());
    http.assert_nothing_sent();

    Ok(())
}

#[laravel::test(app = on_gke)]
async fn without_a_key_the_iam_credentials_api_signs_the_url(app: Application) -> laravel::Result<()> {
    at(&app, "2019-02-01T09:00:00Z");
    let account = "files@example-project.iam.gserviceaccount.com";
    let http = client::fake()
        .with(&format!("{METADATA}/email"), account)
        .with(&format!("{METADATA}/token"), token("from-metadata"))
        .with(
            "iamcredentials.googleapis.com/*",
            json!({ "keyId": "1", "signedBlob": STANDARD.encode([0xde, 0xad, 0xbe, 0xef]) }),
        )
        .prevent_stray_requests();

    let disk = gcs().await?;
    let url = disk.temporary_url("notes/a.txt", 5.minutes()).await?;

    assert_eq!(
        url,
        "http://127.0.0.1:4443/example-bucket/app-1/notes/a.txt?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=\
         files%40example-project.iam.gserviceaccount.com%2F20190201%2Fauto%2Fstorage%2Fgoog4_request\
         &X-Goog-Date=20190201T090000Z&X-Goog-Expires=300&X-Goog-SignedHeaders=host&X-Goog-Signature=deadbeef"
    );
    let sent = http.sent();
    let email = sent.iter().find(|request| request.url().ends_with("/email")).unwrap();
    assert_eq!(email.header("metadata-flavor"), Some("Google"));
    let sign = sent
        .iter()
        .find(|request| request.url().contains("iamcredentials"))
        .unwrap();
    assert_eq!(sign.method(), Method::POST);
    assert_eq!(
        sign.url(),
        format!("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{account}:signBlob")
    );
    assert_eq!(sign.header("authorization"), Some("Bearer from-metadata"));
    let payload = STANDARD.decode(sign.data()["payload"].as_str().unwrap()).unwrap();
    assert!(
        String::from_utf8(payload)
            .unwrap()
            .starts_with("GOOG4-RSA-SHA256\n20190201T090000Z\n20190201/auto/storage/goog4_request\n")
    );
    // Google-managed keys sign for 12 hours only.
    assert!(disk.temporary_url("notes/a.txt", 12.hours()).await.is_ok());
    let signed = http.sent().len();
    assert!(disk.temporary_url("notes/a.txt", 12.hours().seconds(1)).await.is_err());
    assert_eq!(http.sent().len(), signed, "refused before signing");

    Ok(())
}
