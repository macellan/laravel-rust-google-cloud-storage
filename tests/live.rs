//! Against a real bucket, when asked: every call of the disk on objects under a fresh prefix, which the test deletes.
//!
//! ```sh
//! GCS_LIVE_BUCKET=my-bucket GCS_LIVE_TOKEN="$(gcloud auth print-access-token)" \
//!     GCS_LIVE_SIGNER=files@my-project.iam.gserviceaccount.com \
//!     cargo test --test live -- --ignored --nocapture
//! ```
//!
//! `GCS_LIVE_SIGNER` is optional: without it, or without `signBlob` on it, the signed URL is skipped and said so.

use std::time::Duration;

use laravel::foundation::ApplicationBuilder;
use laravel::http::client;
use laravel::stream::TryStreamExt as _;
use laravel::testing::prelude::*;
use laravel_gcs::storage::{self, TooLarge};
use laravel_gcs::{DEFAULT_READ_LIMIT, GoogleCloudStorageServiceProvider};
use sha2::{Digest as _, Sha256};

fn live() -> Application {
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let prefix = format!("laravel-rust-google-cloud-storage-test/{}", started.as_millis());
    let builder: ApplicationBuilder = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(GoogleCloudStorageServiceProvider);
        })
        .with_env("GOOGLE_CLOUD_STORAGE_BUCKET", env("GCS_LIVE_BUCKET"))
        .with_env("GOOGLE_CLOUD_STORAGE_PATH_PREFIX", prefix)
        .with_env("GOOGLE_CLOUD_STORAGE_ACCESS_TOKEN", env("GCS_LIVE_TOKEN"))
        .with_env("GOOGLE_CLOUD_STORAGE_SIGNER", env("GCS_LIVE_SIGNER"));
    builder.create()
}

#[laravel::test(app = live)]
#[ignore = "needs a bucket and a token: see the module's documentation"]
async fn every_call_works_on_a_real_bucket(_app: Application) -> laravel::Result<()> {
    let disk = storage::disk("gcs").await?;

    disk.put("notes/hello.txt", "Merhaba, dünya").await?;
    assert!(disk.exists("notes/hello.txt").await?);
    let metadata = disk.metadata("notes/hello.txt").await?;
    assert_eq!(metadata.size, "Merhaba, dünya".len() as u64);
    assert_eq!(metadata.content_type.as_deref(), Some("text/plain"));
    assert!(metadata.last_modified.is_some());
    assert_eq!(disk.get("notes/hello.txt").await?, "Merhaba, dünya");
    println!("put, exists, metadata, get: ok");

    // Nine MiB, more than a plain read takes.
    let large: Vec<u8> = (0..9 * 1024 * 1024)
        .map(|i: u32| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    disk.put("files/large.bin", large.clone()).await?;
    let error = disk.get("files/large.bin").await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<TooLarge>().map(TooLarge::limit),
        Some(DEFAULT_READ_LIMIT)
    );
    assert_eq!(
        disk.get_with_limit("files/large.bin", 10 * 1024 * 1024).await?.len(),
        large.len()
    );
    let read = disk.read_stream("files/large.bin").await?;
    assert_eq!(read.metadata.size, large.len() as u64);
    let streamed = read
        .stream
        .try_fold(Sha256::new(), |mut hash, chunk| async move {
            hash.update(&chunk);
            Ok(hash)
        })
        .await?
        .finalize();
    assert_eq!(streamed, Sha256::digest(&large));
    println!("9 MiB: refused by get, read by get_with_limit, streamed with the same SHA-256: ok");

    disk.copy("notes/hello.txt", "notes/copy.txt").await?;
    let mut top: Vec<String> = disk.files("notes").try_collect().await?;
    top.sort();
    assert_eq!(top, ["notes/copy.txt", "notes/hello.txt"]);
    let mut all: Vec<String> = disk.all_files("").try_collect().await?;
    all.sort();
    assert_eq!(all, ["files/large.bin", "notes/copy.txt", "notes/hello.txt"]);
    let mut directories: Vec<String> = disk.directories("").try_collect().await?;
    directories.sort();
    assert_eq!(directories, ["files", "notes"]);
    println!("copy, files, all_files, directories: ok");

    match disk.temporary_url("notes/hello.txt", Duration::from_secs(300)).await {
        Ok(url) => {
            let response = client::get(&url).await?;
            assert_eq!(response.text(), "Merhaba, dünya");
            println!("temporary_url: downloaded through the signed URL: ok");
        }
        Err(error) => println!("temporary_url: skipped, {error}"),
    }

    for path in ["notes/hello.txt", "notes/copy.txt", "files/large.bin"] {
        disk.delete(path).await?;
    }
    disk.delete("notes/hello.txt").await?;
    assert!(!disk.exists("notes/hello.txt").await?);
    let left: Vec<String> = disk.all_files("").try_collect().await?;
    assert_eq!(left, Vec::<String>::new());
    println!("delete (twice for one), nothing left: ok");

    Ok(())
}
