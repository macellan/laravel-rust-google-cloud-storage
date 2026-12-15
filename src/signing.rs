//! What the disk signs: V4 signed URLs and the service account's JWT,
//! as pure functions of their inputs. `Auth` signs the result.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::time::Timestamp;
use sha2::{Digest as _, Sha256};

/// The OAuth scope of the disk's tokens: objects only, never the bucket's
/// settings.
pub(crate) const SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_write";

/// Percent-encodes every byte but RFC 3986's unreserved characters, and `/`
/// too unless `keep_slash`: V4 signing's encoding, and the JSON API's for an
/// object's name in a path or a query.
pub(crate) fn encode(text: &str, keep_slash: bool) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => encoded.push(char::from(byte)),
            b'/' if keep_slash => encoded.push('/'),
            _ => write!(encoded, "%{byte:02X}").expect("writing to a String never fails"),
        }
    }
    encoded
}

/// A V4 signed URL before its signature.
pub(crate) struct Unsigned {
    /// The URL, to which `&X-Goog-Signature=` and the signature in hex go.
    pub url: String,
    /// What the account signs with RSA-SHA256.
    pub string_to_sign: String,
}

/// A V4 signed URL that lets anyone `GET` `object` for `expires` seconds
/// from `now`, path-style on `endpoint` (`scheme://host[:port]`), signed by
/// `email`, the only signed header being `host` (Cloud Storage, "V4 signing
/// process").
pub(crate) fn v4_get(
    endpoint: &str,
    bucket: &str,
    object: &str,
    email: &str,
    now: Timestamp,
    expires: u64,
) -> Unsigned {
    let (scheme, host) = endpoint.split_once("://").expect("Gcs::new checks the endpoint");
    let date = now.strftime("%Y%m%d");
    let time = now.strftime("%Y%m%dT%H%M%SZ");
    let scope = format!("{date}/auto/storage/goog4_request");
    let path = format!("/{}/{}", encode(bucket, false), encode(object, true));
    let query = format!(
        "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential={}&X-Goog-Date={time}&X-Goog-Expires={expires}\
         &X-Goog-SignedHeaders=host",
        encode(&format!("{email}/{scope}"), false),
    );
    let canonical_request = format!("GET\n{path}\n{query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD");

    Unsigned {
        url: format!("{scheme}://{host}{path}?{query}"),
        string_to_sign: format!(
            "GOOG4-RSA-SHA256\n{time}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request))
        ),
    }
}

/// The header and claims of the JWT that a service account trades for an
/// hour's token at `audience`, its key's token URI (Google's "OAuth 2.0 for
/// server to server applications"), before the RS256 signature.
pub(crate) fn jwt(email: &str, key_id: &str, audience: &str, now: Timestamp) -> String {
    let header = serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": key_id });
    let claims = serde_json::json!({
        "iss": email,
        "scope": SCOPE,
        "aud": audience,
        "iat": now.as_second(),
        "exp": now.as_second() + 3600,
    });

    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_keeps_only_unreserved_characters_and_slashes_when_asked() {
        assert_eq!(encode("a-Z_0.9~/b c&d+é", true), "a-Z_0.9~/b%20c%26d%2B%C3%A9");
        assert_eq!(encode("dir/file.txt", false), "dir%2Ffile.txt");
    }

    /// Google's conformance vector "Forward Slashes should not be stripped"
    /// (googleapis/conformance-tests, `storage/v1/v4_signatures.json`): an
    /// object name with a leading slash and an `&`, which the disk's paths
    /// never have, so only this function can reach it.
    #[test]
    fn a_v4_string_to_sign_matches_googles_vector_for_slashes_and_ampersands() {
        let unsigned = v4_get(
            "https://storage.googleapis.com",
            "test-bucket",
            "/path/with/slashes/under_score/amper&sand/file.ext",
            "test-iam-credentials@dummy-project-id.iam.gserviceaccount.com",
            "2019-02-01T09:00:00Z".parse().unwrap(),
            10,
        );

        assert_eq!(
            unsigned.url,
            "https://storage.googleapis.com/test-bucket//path/with/slashes/under_score/amper%26sand/file.ext\
             ?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=test-iam-credentials%40dummy-project-id.iam.\
             gserviceaccount.com%2F20190201%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20190201T090000Z\
             &X-Goog-Expires=10&X-Goog-SignedHeaders=host"
        );
        assert_eq!(
            unsigned.string_to_sign,
            "GOOG4-RSA-SHA256\n20190201T090000Z\n20190201/auto/storage/goog4_request\n\
             63c601ecd6ccfec84f1113fc906609cbdf7651395f4300cecd96ddd2c35164f8"
        );
    }
}
