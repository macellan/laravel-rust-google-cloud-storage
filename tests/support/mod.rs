//! A service account's key for the tests, made afresh on each run, so the repository holds no private key: in the
//! JSON shape Google gives, under the e-mail of Google's conformance vectors so signed URLs keep their form.

// Each test file uses part of this.
#![allow(dead_code)]

use std::sync::LazyLock;

use rsa::pkcs1v15::VerifyingKey;
use rsa::pkcs8::{EncodePrivateKey as _, LineEnding};
use rsa::{PrivateKey, PublicKey};
use sha2::Sha256;

pub const EMAIL: &str = "test-iam-credentials@dummy-project-id.iam.gserviceaccount.com";
pub const TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
pub const KEY_ID: &str = "ffffffffffffffffffffffffffffffffffffffff";

pub struct TestKey {
    /// The key file's JSON.
    pub json: String,
    /// What checks the key's signatures.
    pub verifier: VerifyingKey<Sha256>,
}

pub static KEY: LazyLock<TestKey> = LazyLock::new(|| {
    let private = PrivateKey::new(&mut getrandom::SysRng, 2048).expect("an RSA key");
    let pem = private.to_pkcs8_pem(LineEnding::LF).expect("the key as PKCS #8");
    let json = serde_json::json!({
        "type": "service_account",
        "client_email": EMAIL,
        "private_key_id": KEY_ID,
        "private_key": pem.as_str(),
        "token_uri": TOKEN_URI,
    })
    .to_string();

    TestKey {
        json,
        verifier: VerifyingKey::new(PublicKey::from(private)),
    }
});
