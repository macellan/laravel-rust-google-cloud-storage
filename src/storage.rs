//! Every disk by name: the framework's (`local`, `public`, `s3`, ...) and [`GCS`]. The framework has no way to add a
//! driver, so an application that uses the `gcs` disk reaches all of its disks through this module, with the same
//! calls whichever disk `FILESYSTEM_DISK` or a name picks. Fakes of the framework's disks (`laravel::storage::fake`)
//! still apply.

use std::fmt;
use std::time::SystemTime;

use laravel::storage::{self, ByteStream, Bytes, Contents, EntryStream};
use laravel::time::ExactDuration;

use crate::gcs::Gcs;

/// The name of the disk this crate serves.
pub const GCS: &str = "gcs";

/// How much `get` reads at most, as on the framework's disks: 8 MiB. Read larger files with `get_with_limit` or
/// `read_stream`.
pub const DEFAULT_READ_LIMIT: u64 = 8 * 1024 * 1024;

/// A disk: one of the framework's, or the GCS one.
#[derive(Clone, Debug)]
pub enum Disk {
    Framework(storage::Disk),
    Gcs(Gcs),
}

/// A file's size, MIME type and modification time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub size: u64,
    pub content_type: Option<String>,
    pub last_modified: Option<SystemTime>,
}

/// A file being read: its metadata, then its bytes as they arrive.
pub struct ReadFile {
    pub metadata: Metadata,
    pub stream: ByteStream,
}

impl fmt::Debug for ReadFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadFile")
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

/// A file that doesn't exist, on any disk. Match it with `error.is::<NotFound>()`; the framework's own `NotFound`
/// never leaves this module.
#[derive(Debug)]
pub struct NotFound {
    path: String,
}

impl NotFound {
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl fmt::Display for NotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the file `{}` doesn't exist", self.path.escape_debug())
    }
}

impl std::error::Error for NotFound {}

/// A file larger than a read's limit, on any disk. Match it with `error.is::<TooLarge>()`.
#[derive(Debug)]
pub struct TooLarge {
    path: String,
    limit: u64,
}

impl TooLarge {
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.limit
    }
}

impl fmt::Display for TooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the file `{}` is larger than the {}-byte read limit",
            self.path.escape_debug(),
            self.limit
        )
    }
}

impl std::error::Error for TooLarge {}

#[track_caller]
pub(crate) fn not_found(path: &str) -> laravel::Error {
    laravel::Error::new(500, NotFound { path: path.to_owned() })
}

#[track_caller]
pub(crate) fn too_large(path: &str, limit: u64) -> laravel::Error {
    laravel::Error::new(
        500,
        TooLarge {
            path: path.to_owned(),
            limit,
        },
    )
}

/// The disk named `name`. Opening one contacts nothing.
///
/// # Errors
///
/// When no disk has the name, or its configuration is invalid, such as a bucket missing.
pub async fn disk(name: &str) -> laravel::Result<Disk> {
    if name == GCS {
        return Ok(Disk::Gcs(Gcs::clone(&*laravel::resolve::<Gcs>().await?)));
    }

    Ok(Disk::Framework(storage::disk(name)?))
}

/// The disk that `FILESYSTEM_DISK` names.
///
/// # Errors
///
/// [`disk`]'s.
pub async fn default_disk() -> laravel::Result<Disk> {
    disk(&laravel::config().filesystems.default).await
}

impl Disk {
    /// Writes `contents` to `path`, replacing any file there.
    pub async fn put(&self, path: &str, contents: impl Contents) -> laravel::Result<()> {
        let contents = contents.into_bytes();
        match self {
            Self::Framework(disk) => disk.put(path, contents).await,
            Self::Gcs(gcs) => gcs.put(path, contents).await,
        }
    }

    /// Reads a file of up to 8 MiB ([`DEFAULT_READ_LIMIT`]).
    pub async fn get(&self, path: &str) -> laravel::Result<Bytes> {
        self.get_with_limit(path, DEFAULT_READ_LIMIT).await
    }

    /// Reads a file of up to `limit` bytes; a larger one fails with [`TooLarge`].
    pub async fn get_with_limit(&self, path: &str, limit: u64) -> laravel::Result<Bytes> {
        match self {
            Self::Framework(disk) => disk
                .get_with_limit(path, limit)
                .await
                .map_err(|error| ours(error, path)),
            Self::Gcs(gcs) => gcs.get_with_limit(path, limit).await,
        }
    }

    /// The file's metadata and its bytes as they arrive, of any size: for downloads and copies that shouldn't hold
    /// the whole file in memory.
    pub async fn read_stream(&self, path: &str) -> laravel::Result<ReadFile> {
        match self {
            Self::Framework(disk) => {
                let read = disk.read_stream(path).await.map_err(|error| ours(error, path))?;
                Ok(ReadFile {
                    metadata: Metadata {
                        size: read.metadata.size,
                        content_type: read.metadata.content_type,
                        last_modified: read.metadata.last_modified,
                    },
                    stream: read.stream,
                })
            }
            Self::Gcs(gcs) => gcs.read_stream(path).await,
        }
    }

    pub async fn exists(&self, path: &str) -> laravel::Result<bool> {
        match self {
            Self::Framework(disk) => disk.exists(path).await,
            Self::Gcs(gcs) => gcs.exists(path).await,
        }
    }

    pub async fn metadata(&self, path: &str) -> laravel::Result<Metadata> {
        match self {
            Self::Framework(disk) => {
                let metadata = disk.metadata(path).await.map_err(|error| ours(error, path))?;
                Ok(Metadata {
                    size: metadata.size,
                    content_type: metadata.content_type,
                    last_modified: metadata.last_modified,
                })
            }
            Self::Gcs(gcs) => gcs.metadata(path).await,
        }
    }

    /// The file's size in bytes.
    pub async fn size(&self, path: &str) -> laravel::Result<u64> {
        Ok(self.metadata(path).await?.size)
    }

    /// Deletes a file; a missing one is already deleted.
    pub async fn delete(&self, path: &str) -> laravel::Result<()> {
        match self {
            Self::Framework(disk) => disk.delete(path).await,
            Self::Gcs(gcs) => gcs.delete(path).await,
        }
    }

    /// Copies a file to `destination` on the same disk.
    pub async fn copy(&self, path: &str, destination: &str) -> laravel::Result<()> {
        match self {
            Self::Framework(disk) => disk.copy(path, destination).await.map_err(|error| ours(error, path)),
            Self::Gcs(gcs) => gcs.copy(path, destination).await,
        }
    }

    /// The files directly in the directory `path`.
    pub fn files(&self, path: &str) -> EntryStream {
        match self {
            Self::Framework(disk) => disk.files(path),
            Self::Gcs(gcs) => gcs.files(path, false),
        }
    }

    /// The files in the directory `path` and its subdirectories.
    pub fn all_files(&self, path: &str) -> EntryStream {
        match self {
            Self::Framework(disk) => disk.all_files(path),
            Self::Gcs(gcs) => gcs.files(path, true),
        }
    }

    /// The directories directly in the directory `path`, each as `path/name`. Read a page at a time on a bucket; in
    /// no set order on a local disk.
    pub fn directories(&self, path: &str) -> EntryStream {
        match self {
            Self::Framework(disk) => disk.directories(path),
            Self::Gcs(gcs) => gcs.directories(path),
        }
    }

    /// A URL that downloads `path` for `expires_in`: signed with `APP_KEY` on a local disk, presigned by S3,
    /// V4-signed for GCS (seven days at most with a key, twelve hours without).
    pub async fn temporary_url(&self, path: &str, expires_in: impl Into<ExactDuration>) -> laravel::Result<String> {
        let expires_in = expires_in.into();
        match self {
            Self::Framework(disk) => disk.temporary_url(path, expires_in).await,
            Self::Gcs(gcs) => gcs.temporary_url(path, *expires_in).await,
        }
    }
}

/// The framework's `NotFound` and `TooLarge` as this module's.
fn ours(error: laravel::Error, path: &str) -> laravel::Error {
    if error.is::<storage::NotFound>() {
        not_found(path)
    } else if let Some(limit) = error.downcast_ref::<storage::TooLarge>().map(storage::TooLarge::limit) {
        too_large(path, limit)
    } else {
        error
    }
}
