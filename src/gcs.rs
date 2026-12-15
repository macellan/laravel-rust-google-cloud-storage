//! The `gcs` disk: Google Cloud Storage through its JSON API, on the framework's HTTP client.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use laravel::config::Section;
use laravel::container::singleton;
use laravel::http::client::{self, Backoff, PendingRequest};
use laravel::storage::{ByteStream, Bytes, EntryStream};
use laravel::stream::TryStreamExt as _;
use laravel::time::{Timestamp, ToSpan as _};
use serde::Deserialize;

use crate::auth::Auth;
use crate::config::GoogleCloudStorage;
use crate::signing::{self, encode};
use crate::storage::{DEFAULT_READ_LIMIT, Metadata, ReadFile, not_found, too_large};

/// A bucket, or the part of it under the path prefix. Clones share the account and its cached token.
#[derive(Clone)]
pub struct Gcs {
    bucket: String,
    /// Empty, or the path prefix with one trailing `/`.
    prefix: String,
    /// `scheme://host[:port]`, without a trailing `/`.
    endpoint: String,
    auth: Arc<Auth>,
}

#[singleton]
async fn gcs(config: Section<GoogleCloudStorage>) -> laravel::Result<Gcs> {
    Gcs::new(&config)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Object {
    /// A decimal string, as the JSON API sends 64-bit numbers.
    size: String,
    /// The object's version, which a streamed read holds on to. Emulators may leave it out.
    generation: Option<String>,
    content_type: Option<String>,
    updated: Option<Timestamp>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListPage {
    #[serde(default)]
    items: Vec<ListedObject>,
    /// The "directories" a delimited listing found: each `prefix/name/`.
    #[serde(default)]
    prefixes: Vec<String>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct ListedObject {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rewrite {
    done: bool,
    rewrite_token: Option<String>,
}

impl Gcs {
    /// The disk that `config` describes. It contacts nothing.
    ///
    /// # Errors
    ///
    /// Without a bucket, with an endpoint that isn't `http(s)://host[:port]`, or with a key that isn't a service
    /// account's.
    pub fn new(config: &GoogleCloudStorage) -> laravel::Result<Self> {
        if config.bucket.is_empty() {
            return Err(laravel::Error::msg("the gcs disk needs GOOGLE_CLOUD_STORAGE_BUCKET"));
        }
        let endpoint = config.api_endpoint.trim_end_matches('/');
        let authority = endpoint
            .strip_prefix("https://")
            .or_else(|| endpoint.strip_prefix("http://"));
        if authority.is_none_or(|authority| authority.is_empty() || authority.contains(['/', '?', '#'])) {
            return Err(laravel::Error::msg(format!(
                "GOOGLE_CLOUD_STORAGE_API_ENDPOINT `{endpoint}` isn't http(s)://host[:port]"
            )));
        }
        let prefix = config.path_prefix.trim_matches('/');

        Ok(Self {
            bucket: config.bucket.clone(),
            prefix: if prefix.is_empty() {
                String::new()
            } else {
                format!("{prefix}/")
            },
            endpoint: endpoint.to_owned(),
            auth: Arc::new(Auth::new(
                given(config.key_json.as_ref()),
                given(config.access_token.as_ref()),
                given(config.signer.as_ref()),
            )?),
        })
    }

    /// Writes `contents` to `path` in one request, replacing any object there.
    pub async fn put(&self, path: &str, contents: Bytes) -> laravel::Result<()> {
        let content_type = mime_guess::from_path(path)
            .first_raw()
            .unwrap_or("application/octet-stream");
        let url = format!(
            "{}/upload/storage/v1/b/{}/o?uploadType=media&name={}",
            self.endpoint,
            encode(&self.bucket, false),
            encode(&self.key(path, false)?, false),
        );

        self.send(client::post(url).body(contents, content_type))
            .await
            .and_then(|response| response.ok_or_else(|| self.no_bucket()))
            .map_err(|error| failed(error, "write", path))?;

        Ok(())
    }

    /// Reads a file of up to 8 MiB, as the framework's disks do.
    pub async fn get(&self, path: &str) -> laravel::Result<Bytes> {
        self.get_with_limit(path, DEFAULT_READ_LIMIT).await
    }

    /// Reads a file of up to `limit` bytes; a larger one fails with [`TooLarge`](crate::TooLarge) before its bytes
    /// are read.
    pub async fn get_with_limit(&self, path: &str, limit: u64) -> laravel::Result<Bytes> {
        let (metadata, generation) = self.object(path).await?;
        if metadata.size > limit {
            return Err(too_large(path, limit));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(metadata.size).unwrap_or_default());
        let mut stream = self.open(path, generation.as_deref()).await?;
        while let Some(chunk) = stream.try_next().await? {
            if (bytes.len() + chunk.len()) as u64 > limit {
                return Err(too_large(path, limit));
            }
            bytes.extend_from_slice(&chunk);
        }

        Ok(Bytes::from(bytes))
    }

    /// The file's metadata and its bytes as they arrive, of any size. The bytes are those of the version the
    /// metadata describes, even if the object is replaced meanwhile.
    pub async fn read_stream(&self, path: &str) -> laravel::Result<ReadFile> {
        let (metadata, generation) = self.object(path).await?;
        let stream = self.open(path, generation.as_deref()).await?;

        Ok(ReadFile { metadata, stream })
    }

    /// The bytes of `path`'s object, of its `generation` when given, as they arrive.
    async fn open(&self, path: &str, generation: Option<&str>) -> laravel::Result<ByteStream> {
        let mut url = format!("{}?alt=media", self.object_url(path)?);
        if let Some(generation) = generation {
            url.push_str("&generation=");
            url.push_str(&encode(generation, false));
        }
        let response = match retrying(client::get(url).token(self.auth.token().await?))
            .stream()
            .await
        {
            Ok(response) if response.status() == 404 => return Err(not_found(path)),
            Ok(response) if !response.successful() => {
                return Err(failed(
                    laravel::Error::msg(format!("the JSON API answered {}", response.status())),
                    "read",
                    path,
                ));
            }
            Ok(response) => response,
            Err(client::Error::Status(response)) if response.status() == 404 => {
                return Err(not_found(path));
            }
            Err(error) => return Err(failed(error.into(), "read", path)),
        };

        Ok(Box::pin(response.chunks().map_err(laravel::Error::from)))
    }

    pub async fn exists(&self, path: &str) -> laravel::Result<bool> {
        let response = self
            .send(client::get(self.object_url(path)?))
            .await
            .map_err(|error| failed(error, "read", path))?;

        Ok(response.is_some())
    }

    pub async fn metadata(&self, path: &str) -> laravel::Result<Metadata> {
        Ok(self.object(path).await?.0)
    }

    /// Deletes `path`; a missing object is already deleted.
    pub async fn delete(&self, path: &str) -> laravel::Result<()> {
        self.send(client::delete(self.object_url(path)?))
            .await
            .map_err(|error| failed(error, "delete", path))?;

        Ok(())
    }

    /// Copies `from` to `to` inside the bucket. A rewrite, not a copy, since one request may not finish a large
    /// object; the token resumes it.
    pub async fn copy(&self, from: &str, to: &str) -> laravel::Result<()> {
        let url = format!(
            "{}/rewriteTo/b/{}/o/{}",
            self.object_url(from)?,
            encode(&self.bucket, false),
            encode(&self.key(to, false)?, false),
        );
        let mut token: Option<String> = None;
        loop {
            let url = match &token {
                Some(token) => format!("{url}?rewriteToken={}", encode(token, false)),
                None => url.clone(),
            };
            let Some(response) = self
                .send(client::post(url).json(serde_json::json!({})))
                .await
                .map_err(|error| failed(error, "copy", from))?
            else {
                return Err(not_found(from));
            };
            let rewrite: Rewrite = response.json()?;
            if rewrite.done {
                return Ok(());
            }
            token = Some(
                rewrite
                    .rewrite_token
                    .ok_or_else(|| laravel::Error::msg("the gcs disk sent an unfinished rewrite without a token"))?,
            );
        }
    }

    /// The files under the directory `path` (the whole disk for `""`), and under its subdirectories when
    /// `recursive`, a page of 1000 at a time.
    pub fn files(&self, path: &str, recursive: bool) -> EntryStream {
        let gcs = self.clone();
        let path = path.to_owned();

        Box::pin(laravel::stream::try_stream! {
            let directory = gcs.key(&path, true)?;
            let prefix = if directory == gcs.prefix { directory } else { format!("{directory}/") };
            let mut token = None;
            loop {
                let page = gcs.list_page(&prefix, recursive, token.as_deref()).await?;
                for object in page.items {
                    if let Some(name) = object.name.strip_prefix(&gcs.prefix).filter(|name| !name.ends_with('/')) {
                        yield name.to_owned();
                    }
                }
                token = page.next_page_token;
                if token.is_none() {
                    break;
                }
            }
        })
    }

    /// The directories directly in the directory `path` (the whole disk's top for `""`), as the framework's disks
    /// give them: `path/name`, a page of 1000 at a time. GCS has no directories; these are the common prefixes of
    /// the objects' names up to their next `/`.
    pub fn directories(&self, path: &str) -> EntryStream {
        let gcs = self.clone();
        let path = path.to_owned();

        Box::pin(laravel::stream::try_stream! {
            let directory = gcs.key(&path, true)?;
            let prefix = if directory == gcs.prefix { directory } else { format!("{directory}/") };
            let mut token = None;
            loop {
                let page = gcs.list_page(&prefix, false, token.as_deref()).await?;
                for name in page.prefixes {
                    if let Some(name) = name.strip_prefix(&gcs.prefix).and_then(|name| name.strip_suffix('/')) {
                        yield name.to_owned();
                    }
                }
                token = page.next_page_token;
                if token.is_none() {
                    break;
                }
            }
        })
    }

    /// A V4 signed URL that downloads `path` for `expires_in`: from a second up to seven days with a key, up to
    /// twelve hours without one.
    pub async fn temporary_url(&self, path: &str, expires_in: Duration) -> laravel::Result<String> {
        let seconds = expires_in.as_secs();
        let longest = self.auth.longest_signed_url();
        if !(1..=longest).contains(&seconds) {
            return Err(laravel::Error::msg(format!(
                "a gcs signed URL lasts from a second up to {longest} seconds"
            )));
        }
        let unsigned = signing::v4_get(
            &self.endpoint,
            &self.bucket,
            &self.key(path, false)?,
            &self.auth.email().await?,
            laravel::now().timestamp(),
            seconds,
        );
        let signature = self.auth.sign(unsigned.string_to_sign.as_bytes()).await?;

        Ok(format!("{}&X-Goog-Signature={}", unsigned.url, hex::encode(signature)))
    }

    /// The object's metadata and generation.
    async fn object(&self, path: &str) -> laravel::Result<(Metadata, Option<String>)> {
        let Some(response) = self
            .send(client::get(self.object_url(path)?))
            .await
            .map_err(|error| failed(error, "read", path))?
        else {
            return Err(not_found(path));
        };
        let object: Object = response.json()?;
        let size = object
            .size
            .parse()
            .map_err(|_| laravel::Error::msg(format!("the gcs disk sent the size `{}`", object.size)))?;

        Ok((
            Metadata {
                size,
                content_type: object.content_type,
                last_modified: object.updated.and_then(|updated| SystemTime::try_from(updated).ok()),
            },
            object.generation,
        ))
    }

    async fn list_page(&self, prefix: &str, recursive: bool, token: Option<&str>) -> laravel::Result<ListPage> {
        let mut url = format!(
            "{}/storage/v1/b/{}/o?prefix={}",
            self.endpoint,
            encode(&self.bucket, false),
            encode(prefix, false),
        );
        if !recursive {
            url.push_str("&delimiter=%2F");
        }
        if let Some(token) = token {
            url.push_str("&pageToken=");
            url.push_str(&encode(token, false));
        }
        let response = self
            .send(client::get(url))
            .await
            .and_then(|response| response.ok_or_else(|| self.no_bucket()))
            .map_err(|error| failed(error, "list", prefix))?;

        Ok(response.json()?)
    }

    /// Sends `request` with the account's token: `None` for a 404.
    async fn send(&self, request: PendingRequest) -> laravel::Result<Option<client::Response>> {
        match retrying(request.token(self.auth.token().await?)).await {
            Ok(response) => Ok(Some(response)),
            Err(client::Error::Status(response)) if response.status() == 404 => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// The JSON API's URL of the object at `path`.
    fn object_url(&self, path: &str) -> laravel::Result<String> {
        Ok(format!(
            "{}/storage/v1/b/{}/o/{}",
            self.endpoint,
            encode(&self.bucket, false),
            encode(&self.key(path, false)?, false),
        ))
    }

    /// The object's name for `path`, under the prefix. `path` follows the framework's rules: relative, no `..`, no
    /// backslash or control character; empty and `.` segments drop out.
    fn key(&self, path: &str, allow_empty: bool) -> laravel::Result<String> {
        let invalid = |reason: &str| {
            laravel::Error::msg(format!(
                "the storage path `{}` is invalid: {reason}",
                path.escape_debug()
            ))
        };
        if path.starts_with('/') || path.contains('\\') || path.chars().any(char::is_control) {
            return Err(invalid(
                "it must be relative, without control characters or backslashes",
            ));
        }
        let mut segments = Vec::new();
        for segment in path.split('/') {
            match segment {
                "" | "." => {}
                ".." => return Err(invalid("parent traversal is forbidden")),
                segment => segments.push(segment),
            }
        }
        if segments.is_empty() && !allow_empty {
            return Err(invalid("an object path is required"));
        }

        Ok(format!("{}{}", self.prefix, segments.join("/")))
    }

    fn no_bucket(&self) -> laravel::Error {
        laravel::Error::msg(format!("the gcs bucket `{}` doesn't exist", self.bucket))
    }
}

impl fmt::Debug for Gcs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gcs")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// Retries what may pass a moment later: no answer, a 429 or a 5xx (Cloud Storage, "Retry strategy"). Any other
/// status is final at once.
pub(crate) fn retrying(request: PendingRequest) -> PendingRequest {
    request
        .retry(3, Backoff::exponential(200.milliseconds()))
        .retry_when(|error, _| match error {
            client::Error::Connection(_) => true,
            client::Error::Status(response) => response.status() == 429 || response.status().is_server_error(),
            _ => false,
        })
}

/// A setting that is set and not blank.
fn given(value: Option<&String>) -> Option<&str> {
    value.map(|value| value.trim()).filter(|value| !value.is_empty())
}

fn failed(error: laravel::Error, action: &str, path: &str) -> laravel::Error {
    error.context(format!("the gcs disk couldn't {action} `{}`", path.escape_debug()))
}
