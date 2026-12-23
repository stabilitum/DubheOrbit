use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;

use crate::security::{MIN_SECRET_BYTES, SESSION_TOKEN_BYTES, SecurityError};

type HmacSha256 = Hmac<Sha256>;

/// Generates a URL-safe opaque bearer token using the OS CSPRNG.
///
/// Contract:
/// - Time complexity: O(n) for `byte_len`.
/// - Space complexity: O(n) for the random byte buffer and encoded token.
/// - The returned token is a credential and must only be sent to the client through
///   secure channels such as `HttpOnly` cookies.
pub fn generate_url_token(byte_len: usize) -> Result<String, SecurityError> {
    if byte_len < 16 {
        return Err(SecurityError::Config("token byte length is too small"));
    }

    let mut bytes = vec![0_u8; byte_len];
    OsRng.fill_bytes(&mut bytes);
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Hashes a bearer token with HMAC-SHA256 and a caller-provided context string.
///
/// Contract:
/// - Time complexity: O(secret + context + token).
/// - Space complexity: O(1) excluding the encoded digest.
/// - `secret` must be outside the database trust boundary.
/// - `context` 隔离 main-session、op-token、录像回放 capability 与 captcha 摘要。
pub fn hmac_token_hash(secret: &str, context: &str, token: &str) -> Result<String, SecurityError> {
    validate_secret(secret)?;
    if context.is_empty() || token.is_empty() {
        return Err(SecurityError::Config(
            "token hash context or token is empty",
        ));
    }

    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| SecurityError::Crypto)?;
    mac.update(context.as_bytes());
    mac.update(b":");
    mac.update(token.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

/// Verifies a token against a stored HMAC digest without exposing raw token material.
///
/// Contract:
/// - Time complexity: O(secret + context + token + expected_hash).
/// - Space complexity: O(1) excluding decoded digest.
/// - Returns `Ok(false)` for mismatch and malformed stored digest.
pub fn verify_hmac_token_hash(
    secret: &str,
    context: &str,
    token: &str,
    expected_hash: &str,
) -> Result<bool, SecurityError> {
    validate_secret(secret)?;
    if context.is_empty() || token.is_empty() || expected_hash.is_empty() {
        return Ok(false);
    }

    let expected = URL_SAFE_NO_PAD
        .decode(expected_hash)
        .map_err(|_| SecurityError::InvalidEncodedValue)?;
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| SecurityError::Crypto)?;
    mac.update(context.as_bytes());
    mac.update(b":");
    mac.update(token.as_bytes());
    Ok(mac.verify_slice(&expected).is_ok())
}

pub fn session_token() -> Result<String, SecurityError> {
    generate_url_token(SESSION_TOKEN_BYTES)
}

fn validate_secret(secret: &str) -> Result<(), SecurityError> {
    if secret.len() < MIN_SECRET_BYTES {
        return Err(SecurityError::Config("secret is shorter than 32 bytes"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{OP_TOKEN_CONTEXT, PLAYBACK_TOKEN_CONTEXT};

    const TEST_SECRET: &str = "test-secret-change-before-production-32-bytes";

    #[test]
    fn hmac_token_hash_round_trips() {
        let token = "token-value";
        let hash = hmac_token_hash(TEST_SECRET, "main-session", token).expect("hash");
        assert!(verify_hmac_token_hash(TEST_SECRET, "main-session", token, &hash).expect("verify"));
        assert!(
            !verify_hmac_token_hash(TEST_SECRET, "main-session", "wrong", &hash)
                .expect("verify mismatch")
        );
    }

    #[test]
    fn generated_session_token_is_url_safe() {
        let token = session_token().expect("token");
        assert!(
            token
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        );
    }

    #[test]
    fn playback_capability_uses_a_distinct_hmac_domain() {
        let token = "token-value";
        let playback =
            hmac_token_hash(TEST_SECRET, PLAYBACK_TOKEN_CONTEXT, token).expect("playback hash");
        let operation = hmac_token_hash(TEST_SECRET, OP_TOKEN_CONTEXT, token).expect("op hash");

        assert_ne!(playback, operation);
        assert!(
            verify_hmac_token_hash(TEST_SECRET, PLAYBACK_TOKEN_CONTEXT, token, &playback)
                .expect("playback verify")
        );
        assert!(
            !verify_hmac_token_hash(TEST_SECRET, OP_TOKEN_CONTEXT, token, &playback)
                .expect("cross-domain verify")
        );
    }
}
