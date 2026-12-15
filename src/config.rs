use laravel::config::Section;

/// The `gcs` disk's settings, from the environment.
#[derive(Clone, Section)]
pub struct GoogleCloudStorage {
    /// The bucket; the disk refuses to open without one.
    #[env("GOOGLE_CLOUD_STORAGE_BUCKET", default = "")]
    pub bucket: String,
    /// Put before every path, for a bucket that several applications or environments share.
    #[env("GOOGLE_CLOUD_STORAGE_PATH_PREFIX", default = "")]
    pub path_prefix: String,
    /// The JSON API's base URL, and its signed URLs': another for an emulator.
    #[env("GOOGLE_CLOUD_STORAGE_API_ENDPOINT", default = "https://storage.googleapis.com")]
    pub api_endpoint: String,
    /// A service account's JSON key, or the path to the file that holds it. Without one, and without an access
    /// token, the disk asks the metadata server for its tokens: the VM's or the pod's own account, never a key.
    #[env("GOOGLE_CLOUD_STORAGE_KEY_JSON")]
    pub key_json: Option<String>,
    /// An access token the disk uses as it is, such as `gcloud auth print-access-token` gives: for a developer's
    /// machine and for tests, since it expires within the hour and is never renewed.
    #[env("GOOGLE_CLOUD_STORAGE_ACCESS_TOKEN")]
    pub access_token: Option<String>,
    /// The service account that signs URLs when the disk holds no key: the metadata server's own by default.
    /// The account the disk acts as needs `iam.serviceAccounts.signBlob` on it.
    #[env("GOOGLE_CLOUD_STORAGE_SIGNER")]
    pub signer: Option<String>,
}
