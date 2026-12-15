//! A Google Cloud Storage disk for [Laravel for Rust](https://github.com/laravel/rust-framework) applications.
//!
//! The framework stores files on local disks, S3-compatible buckets and Laravel Cloud, and has no way to add a
//! driver. This crate adds a `gcs` disk beside them, on Cloud Storage's JSON API and the framework's HTTP client:
//! [`storage::disk`] gives the `gcs` disk for its name and the framework's disk for any other, so an application
//! reaches all of its disks through the one [`Disk`] type.
//!
//! ```no_run
//! # async fn example() -> laravel::Result<()> {
//! use laravel_gcs::storage;
//!
//! let disk = storage::disk("gcs").await?;
//! disk.put("invoices/paid.txt", "Paid").await?;
//! let read = disk.read_stream("invoices/paid.txt").await?;
//! assert_eq!(read.metadata.size, 4);
//! # Ok(()) }
//! ```
//!
//! Register [`GoogleCloudStorageServiceProvider`] in `src/app.rs`. The disk reads its settings from the environment ([`GoogleCloudStorage`]): the bucket, an optional path prefix,
//! and the account. On Compute Engine, Cloud Run or GKE it needs no key: it asks the metadata server for the VM's
//! or the workload's account. Elsewhere it takes a service account's JSON key, or, on a developer's machine, an
//! access token from `gcloud auth print-access-token`.

mod auth;
mod config;
mod gcs;
mod provider;
mod signing;
pub mod storage;

pub use config::GoogleCloudStorage;
pub use gcs::Gcs;
pub use provider::GoogleCloudStorageServiceProvider;
pub use storage::{DEFAULT_READ_LIMIT, Disk, GCS, Metadata, NotFound, ReadFile, TooLarge, default_disk, disk};
