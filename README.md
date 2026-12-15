# laravel-rust-google-cloud-storage

A Google Cloud Storage disk for [Laravel for Rust](https://github.com/laravel/rust-framework) applications.

The framework stores files on local disks, S3-compatible buckets and Laravel Cloud, and has no way to add a driver.
This crate adds a `gcs` disk beside them, on Cloud Storage's JSON API and the framework's own HTTP client.
`laravel_gcs::storage::disk` gives the `gcs` disk for its name and the framework's disk for any other, so an
application reaches every disk through one `Disk` type, and fakes of the framework's disks keep working in tests.

On Compute Engine, Cloud Run or GKE the disk needs no key: it asks the metadata server for the VM's or the
workload's service account. It needs no HMAC key either, as Cloud Storage's S3-compatible API would.

## Installing

```toml
[dependencies]
laravel-rust-google-cloud-storage = { git = "https://github.com/macellan/laravel-rust-google-cloud-storage", tag = "v0.1.0" }
```

Register the provider in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_gcs::GoogleCloudStorageServiceProvider);
    })
```

## Configuration

| Variable | Means |
| --- | --- |
| `GOOGLE_CLOUD_STORAGE_BUCKET` | The bucket. Required. |
| `GOOGLE_CLOUD_STORAGE_PATH_PREFIX` | Put before every path, for a bucket that several applications or environments share. |
| `GOOGLE_CLOUD_STORAGE_KEY_JSON` | A service account's JSON key, or the path to its file. Leave it out on Google Cloud. |
| `GOOGLE_CLOUD_STORAGE_ACCESS_TOKEN` | An access token used as it is, such as `gcloud auth print-access-token` gives: for a developer's machine and tests. It expires within the hour. |
| `GOOGLE_CLOUD_STORAGE_SIGNER` | The service account that signs URLs when the disk holds no key; the metadata server's own by default. |
| `GOOGLE_CLOUD_STORAGE_API_ENDPOINT` | The JSON API's base URL, `https://storage.googleapis.com` by default; another for an emulator. |

Set `FILESYSTEM_DISK=gcs` to make it the default disk.

The account needs **Storage Object User** on the bucket. Signed URLs without a key go through the IAM Credentials
API: the disk's account needs **Service Account Token Creator** on the signing account (on itself, on a VM).

## Using it

```rust
use laravel_gcs::storage;

let disk = storage::default_disk().await?; // or storage::disk("gcs")
disk.put("invoices/2026/1.pdf", bytes).await?;

// Reads stop at 8 MiB, as the framework's do; larger files are read with a limit or as a stream.
let small = disk.get("invoices/2026/1.pdf").await?;
let large = disk.get_with_limit("exports/day.csv", 64 * 1024 * 1024).await?;
let read = disk.read_stream("videos/intro.mp4").await?; // read.metadata, read.stream

let url = disk.temporary_url("invoices/2026/1.pdf", Duration::from_secs(600)).await?;
```

| Call | On `gcs` |
| --- | --- |
| `put` | One upload request; the content type comes from the path. |
| `get`, `get_with_limit` | The object's size is checked before its bytes are read; a larger file fails with `TooLarge`. |
| `read_stream` | The metadata, then the bytes as they arrive, of the version the metadata described. |
| `exists`, `metadata`, `size`, `delete`, `copy` | `delete` of a missing object succeeds; `copy` resumes a long rewrite. |
| `files`, `all_files`, `directories` | Listed a page of 1000 at a time; directories are the common prefixes of names. |
| `temporary_url` | A V4 signed URL: up to seven days with a key, twelve hours without (Google keeps `signBlob`'s keys that long). |

Missing files fail with `laravel_gcs::NotFound` and oversized reads with `laravel_gcs::TooLarge` on every disk;
match them with `error.is::<NotFound>()` or `error.downcast_ref::<TooLarge>()`.

Requests that may pass a moment later (no answer, 429, 5xx) are retried three times with exponential backoff.

## Testing

```sh
cargo test
```

The tests run against the framework's HTTP fake: the JSON API's exact requests, the token exchange and its cache, the
metadata server, and V4 signed URLs in the form of Google's published conformance vectors. The service account key they
sign with is made afresh on each run, so the repository holds no private key.

`tests/live.rs` runs every call against a real bucket under a fresh prefix, and deletes what it wrote:

```sh
GCS_LIVE_BUCKET=my-bucket GCS_LIVE_TOKEN="$(gcloud auth print-access-token)" \
    cargo test --test live -- --ignored --nocapture
```

## License

MIT
