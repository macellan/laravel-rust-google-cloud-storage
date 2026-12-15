//! The disk's account: a service account's key, an access token given as it is, or the metadata server's account
//! (the VM's on Compute Engine, Workload Identity on GKE). It gets the disk's access tokens, keeps each until shortly
//! before it expires, and signs the disk's signed URLs.

use std::sync::{Mutex, MutexGuard, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::http::client;
use rsa::PrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey as _;
use rsa::signature::{SignatureEncoding as _, Signer as _};
use serde::Deserialize;
use sha2::Sha256;

use crate::gcs::retrying;
use crate::signing;

/// The metadata server's default account, as Compute Engine serves it to a VM and GKE to a pod.
pub(crate) const METADATA: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default";
/// A token is renewed this many seconds before it expires, so none expires during a request, which times out
/// after 30.
const RENEW_BEFORE: i64 = 60;
/// Seven days: a V4 signed URL's own limit.
const SEVEN_DAYS: u64 = 7 * 24 * 60 * 60;
/// Twelve hours: how long Google promises to keep the keys that `signBlob` signs with.
const TWELVE_HOURS: u64 = 12 * 60 * 60;

pub(crate) struct Auth {
    account: Account,
    /// The account that signs URLs when the disk holds no key; the metadata server's own when `None`.
    signer: Option<String>,
    token: Mutex<Option<Token>>,
}

enum Account {
    Key(Box<Key>),
    /// A token given as it is, never renewed.
    Token(String),
    /// The account's e-mail, once the metadata server named it.
    MetadataServer(Mutex<Option<String>>),
}

struct Key {
    email: String,
    id: String,
    token_uri: String,
    signer: SigningKey<Sha256>,
}

#[derive(Clone)]
struct Token {
    value: String,
    /// In seconds since the epoch.
    renew_at: i64,
}

/// What a service account's JSON key holds that the disk needs.
#[derive(Deserialize)]
struct KeyFile {
    client_email: String,
    private_key_id: String,
    private_key: String,
    token_uri: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignBlobResponse {
    signed_blob: String,
}

impl Auth {
    /// The key's account (`key` is the JSON or the path to its file), else the token, else the metadata server's.
    pub(crate) fn new(key: Option<&str>, token: Option<&str>, signer: Option<&str>) -> laravel::Result<Self> {
        let account = match (key, token) {
            (Some(key), _) => Account::Key(Box::new(Key::read(key)?)),
            (None, Some(token)) => Account::Token(token.to_owned()),
            (None, None) => Account::MetadataServer(Mutex::new(None)),
        };

        Ok(Self {
            account,
            signer: signer.map(str::to_owned),
            token: Mutex::new(None),
        })
    }

    /// An access token, the cached one unless it is about to expire.
    pub(crate) async fn token(&self) -> laravel::Result<String> {
        if let Account::Token(token) = &self.account {
            return Ok(token.clone());
        }
        let now = laravel::now().timestamp().as_second();
        if let Some(token) = self.lock_token().as_ref().filter(|token| now < token.renew_at) {
            return Ok(token.value.clone());
        }

        let response = match &self.account {
            Account::Key(key) => {
                let claims = signing::jwt(&key.email, &key.id, &key.token_uri, laravel::now().timestamp());
                let signature = URL_SAFE_NO_PAD.encode(key.signer.sign(claims.as_bytes()).to_vec());
                let assertion = format!("{claims}.{signature}");
                retrying(client::post(&key.token_uri))
                    .form([
                        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                        ("assertion", assertion.as_str()),
                    ])
                    .await
            }
            Account::MetadataServer(_) => {
                retrying(client::get(format!("{METADATA}/token")))
                    .header("metadata-flavor", "Google")
                    .await
            }
            Account::Token(_) => unreachable!("a given token returned above"),
        }
        .map_err(|error| laravel::Error::from(error).context("the gcs disk couldn't get an access token"))?;
        let response: TokenResponse = response.json()?;

        let token = Token {
            value: response.access_token,
            renew_at: now + response.expires_in - RENEW_BEFORE,
        };
        *self.lock_token() = Some(token.clone());

        Ok(token.value)
    }

    /// The e-mail of the account that signs URLs.
    pub(crate) async fn email(&self) -> laravel::Result<String> {
        if let Account::Key(key) = &self.account {
            return Ok(key.email.clone());
        }
        if let Some(signer) = &self.signer {
            return Ok(signer.clone());
        }
        let Account::MetadataServer(known) = &self.account else {
            return Err(laravel::Error::msg(
                "the gcs disk signs URLs with an access token only for GOOGLE_CLOUD_STORAGE_SIGNER's account",
            ));
        };
        if let Some(email) = known.lock().unwrap_or_else(PoisonError::into_inner).clone() {
            return Ok(email);
        }

        let response = retrying(client::get(format!("{METADATA}/email")))
            .header("metadata-flavor", "Google")
            .await
            .map_err(|error| laravel::Error::from(error).context("the gcs disk couldn't learn its account"))?;
        let email = response.text().trim().to_owned();
        *known.lock().unwrap_or_else(PoisonError::into_inner) = Some(email.clone());

        Ok(email)
    }

    /// The longest a V4 signed URL may last, in seconds: seven days with a key, V4's own limit. Without one,
    /// `signBlob` signs with Google-managed keys, which Google promises to keep for 12 hours only, so a longer URL
    /// could stop working before its stated expiry.
    pub(crate) const fn longest_signed_url(&self) -> u64 {
        match self.account {
            Account::Key(_) => SEVEN_DAYS,
            Account::Token(_) | Account::MetadataServer(_) => TWELVE_HOURS,
        }
    }

    /// `bytes` signed with RSA-SHA256 by the signing account: locally with the key, or by the IAM Credentials API,
    /// which holds the keys of an account without one (the disk's account needs `iam.serviceAccounts.signBlob` on
    /// the signing account, its own included).
    pub(crate) async fn sign(&self, bytes: &[u8]) -> laravel::Result<Vec<u8>> {
        if let Account::Key(key) = &self.account {
            return Ok(key.signer.sign(bytes).to_vec());
        }

        let email = self.email().await?;
        let response = retrying(client::post(format!(
            "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{email}:signBlob"
        )))
        .token(self.token().await?)
        .json(serde_json::json!({ "payload": STANDARD.encode(bytes) }))
        .await
        .map_err(|error| laravel::Error::from(error).context("the gcs disk couldn't sign a URL"))?;
        let response: SignBlobResponse = response.json()?;

        Ok(STANDARD.decode(response.signed_blob)?)
    }

    fn lock_token(&self) -> MutexGuard<'_, Option<Token>> {
        self.token.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Key {
    /// The key in `key`: its JSON, or the path to the file that holds it.
    fn read(key: &str) -> laravel::Result<Self> {
        let json = if key.trim_start().starts_with('{') {
            key.to_owned()
        } else {
            std::fs::read_to_string(key.trim()).map_err(|error| {
                laravel::Error::msg(format!(
                    "GOOGLE_CLOUD_STORAGE_KEY_JSON's file `{}` can't be read: {error}",
                    key.trim()
                ))
            })?
        };
        let key: KeyFile = serde_json::from_str(&json).map_err(|error| {
            laravel::Error::msg(format!(
                "GOOGLE_CLOUD_STORAGE_KEY_JSON isn't a service account's key: {error}"
            ))
        })?;
        let private_key = PrivateKey::from_pkcs8_pem(&key.private_key).map_err(|error| {
            laravel::Error::msg(format!(
                "GOOGLE_CLOUD_STORAGE_KEY_JSON's private key can't be read: {error}"
            ))
        })?;

        Ok(Self {
            email: key.client_email,
            id: key.private_key_id,
            token_uri: key.token_uri,
            signer: SigningKey::new(private_key),
        })
    }
}
