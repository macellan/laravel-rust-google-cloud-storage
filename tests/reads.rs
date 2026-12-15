//! Reads of any size, the access-token account, a key in a file, and the framework's disks behind the same `Disk`.

use std::time::Duration;

use laravel::foundation::ApplicationBuilder;
use laravel::http::Method;
use laravel::http::client::{self, FakeResponse, Request};
use laravel::stream::TryStreamExt as _;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_gcs::storage::{self, NotFound, TooLarge};
use laravel_gcs::{DEFAULT_READ_LIMIT, GoogleCloudStorageServiceProvider};

mod support;
use support::{EMAIL, KEY, TOKEN_URI};

const EMULATOR: &str = "http://127.0.0.1:4443";
const OBJECTS: &str = "http://127.0.0.1:4443/storage/v1/b/bucket/o";
const SIGNER: &str = "files@example-project.iam.gserviceaccount.com";
const NOW: &str = "2026-12-02T10:00:00Z";

fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(GoogleCloudStorageServiceProvider);
        })
}

/// A developer's machine: an access token from `gcloud auth print-access-token`, URLs signed by a service account.
fn with_token() -> Application {
    configure()
        .with_env("GOOGLE_CLOUD_STORAGE_BUCKET", "bucket")
        .with_env("GOOGLE_CLOUD_STORAGE_API_ENDPOINT", EMULATOR)
        .with_env("GOOGLE_CLOUD_STORAGE_ACCESS_TOKEN", " ya29.given ")
        .with_env("GOOGLE_CLOUD_STORAGE_SIGNER", SIGNER)
        .create()
}

/// A service account, its key in a file.
fn with_key_file() -> Application {
    let file = std::env::temp_dir().join(format!("laravel-gcs-test-key-{}.json", std::process::id()));
    std::fs::write(&file, &KEY.json).expect("the key file");
    configure()
        .with_env("GOOGLE_CLOUD_STORAGE_BUCKET", "bucket")
        .with_env("GOOGLE_CLOUD_STORAGE_API_ENDPOINT", EMULATOR)
        .with_env("GOOGLE_CLOUD_STORAGE_KEY_JSON", file.to_string_lossy().into_owned())
        .create()
}

fn resource(size: u64) -> FakeResponse {
    client::response().json(json!({ "name": "cv.pdf", "size": size.to_string(), "generation": "7" }))
}

fn at(app: &Application, time: &str) {
    app.travel_to(time.parse::<Timestamp>().unwrap());
}

#[laravel::test(app = with_token)]
async fn a_read_streams_the_version_its_metadata_describes(_app: Application) -> laravel::Result<()> {
    let http = client::fake()
        .with(&format!("{OBJECTS}/cv.pdf?alt=media*"), "line one\nline two\n")
        .with(&format!("{OBJECTS}/cv.pdf"), resource(18))
        .prevent_stray_requests();

    let read = storage::disk("gcs").await?.read_stream("cv.pdf").await?;
    assert_eq!(read.metadata.size, 18);
    let bytes: Vec<u8> = read
        .stream
        .try_fold(Vec::new(), |mut bytes, chunk| async move {
            bytes.extend_from_slice(&chunk);
            Ok(bytes)
        })
        .await?;
    assert_eq!(bytes, b"line one\nline two\n");

    let urls: Vec<String> = http.sent().iter().map(|request| request.url().to_owned()).collect();
    assert_eq!(
        urls,
        [
            format!("{OBJECTS}/cv.pdf"),
            format!("{OBJECTS}/cv.pdf?alt=media&generation=7")
        ]
    );

    Ok(())
}

#[laravel::test(app = with_token)]
async fn a_file_over_the_limit_is_refused_before_its_bytes_are_read(_app: Application) -> laravel::Result<()> {
    let http = client::fake()
        .with(&format!("{OBJECTS}/cv.pdf"), resource(DEFAULT_READ_LIMIT + 1))
        .prevent_stray_requests();
    let disk = storage::disk("gcs").await?;

    let error = disk.get("cv.pdf").await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<TooLarge>().map(TooLarge::limit),
        Some(DEFAULT_READ_LIMIT)
    );
    let error = disk.get_with_limit("cv.pdf", 1024).await.unwrap_err();
    assert_eq!(error.downcast_ref::<TooLarge>().map(TooLarge::limit), Some(1024));
    assert!(http.sent().iter().all(|request| !request.url().contains("alt=media")));

    Ok(())
}

#[laravel::test(app = with_token)]
async fn a_given_access_token_is_used_as_it_is(_app: Application) -> laravel::Result<()> {
    let http = client::fake()
        .with(&format!("{OBJECTS}/*"), client::response().status(404))
        .prevent_stray_requests();

    assert!(!storage::disk("gcs").await?.exists("missing.txt").await?);

    let [request]: [Request; 1] = http.sent().try_into().unwrap();
    assert_eq!(request.header("authorization"), Some("Bearer ya29.given"));

    Ok(())
}

#[laravel::test(app = with_token)]
async fn with_an_access_token_the_signer_signs_through_iam(app: Application) -> laravel::Result<()> {
    at(&app, NOW);
    let http = client::fake()
        .with(
            "https://iamcredentials.googleapis.com/*",
            json!({ "keyId": "1", "signedBlob": "AQID" }),
        )
        .prevent_stray_requests();
    let disk = storage::disk("gcs").await?;

    let url = disk.temporary_url("cv.pdf", Duration::from_secs(600)).await?;

    assert!(url.contains("X-Goog-Credential=files%40example-project.iam.gserviceaccount.com%2F20261202"));
    assert!(url.ends_with("&X-Goog-Signature=010203"));
    let [sign]: [Request; 1] = http.sent().try_into().unwrap();
    assert_eq!(sign.method(), Method::POST);
    assert_eq!(
        sign.url(),
        format!("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{SIGNER}:signBlob")
    );
    assert_eq!(sign.header("authorization"), Some("Bearer ya29.given"));
    // Google keeps signBlob's keys for twelve hours only.
    assert!(disk.temporary_url("cv.pdf", Duration::from_hours(13)).await.is_err());

    Ok(())
}

#[laravel::test(app = with_key_file)]
async fn a_key_may_be_the_path_to_its_file(app: Application) -> laravel::Result<()> {
    at(&app, NOW);
    let http = client::fake()
        .with(TOKEN_URI, json!({ "access_token": "from-key", "expires_in": 3600 }))
        .with(&format!("{OBJECTS}/*"), client::response().status(404))
        .prevent_stray_requests();

    assert!(!storage::disk("gcs").await?.exists("missing.txt").await?);

    let [exchange, request]: [Request; 2] = http.sent().try_into().unwrap();
    assert_eq!(exchange.url(), TOKEN_URI);
    assert_eq!(request.header("authorization"), Some("Bearer from-key"));
    let url = storage::disk("gcs")
        .await?
        .temporary_url("cv.pdf", Duration::from_secs(60))
        .await?;
    assert!(url.contains(&EMAIL.replace('@', "%40")));

    Ok(())
}

#[laravel::test(app = with_token)]
async fn the_frameworks_disks_answer_through_the_same_disk(_app: Application) -> laravel::Result<()> {
    let _local = laravel::storage::fake("local")?;
    let disk = storage::disk("local").await?;

    disk.put("notes/a.txt", "hello").await?;
    assert_eq!(disk.get("notes/a.txt").await?, "hello");
    assert_eq!(disk.size("notes/a.txt").await?, 5);
    let read = disk.read_stream("notes/a.txt").await?;
    assert_eq!(read.metadata.size, 5);
    let error = disk.get_with_limit("notes/a.txt", 2).await.unwrap_err();
    assert_eq!(error.downcast_ref::<TooLarge>().map(TooLarge::limit), Some(2));
    let error = disk.get("notes/missing.txt").await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<NotFound>().map(NotFound::path),
        Some("notes/missing.txt")
    );

    Ok(())
}
