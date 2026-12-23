use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;

use crate::security::{CREDENTIAL_CIPHER_CONTEXT, MIN_SECRET_BYTES, SecurityError};

/// AES-256-GCM nonce length in bytes (96-bit, the AES-GCM standard).
const NONCE_BYTES: usize = 12;
/// Derived AES-256 key length in bytes.
const KEY_BYTES: usize = 32;

/// Symmetric authenticated cipher for device credential secrets at rest.
///
/// Contract:
/// - The AES-256 key is derived once via HKDF-SHA256 from the configured `credentialSecret` using
///   the fixed [`CREDENTIAL_CIPHER_CONTEXT`] info string, so the raw config secret is never used
///   directly as a key.
/// - [`encrypt`](CredentialCipher::encrypt) generates a fresh random 96-bit nonce per call and
///   returns base64(`nonce || ciphertext || tag`). AES-GCM appends the 16-byte auth tag to the
///   ciphertext, so decryption is tamper-evident.
/// - [`decrypt`](CredentialCipher::decrypt) reverses this and fails closed on any malformed or
///   tampered input.
/// - Plaintext credential material is never logged; callers must keep it out of audit details.
#[derive(Clone)]
pub struct CredentialCipher {
    key: Key<Aes256Gcm>,
}

impl CredentialCipher {
    /// Builds the cipher by deriving a key from the configured credential secret.
    ///
    /// Rejects secrets shorter than [`MIN_SECRET_BYTES`] so a weak key can never be installed;
    /// production secret uniqueness is enforced separately at startup.
    pub fn from_secret(secret: &str) -> Result<Self, SecurityError> {
        if secret.len() < MIN_SECRET_BYTES {
            return Err(SecurityError::Config(
                "credential secret is shorter than 32 bytes",
            ));
        }
        let hkdf = Hkdf::<Sha256>::new(None, secret.as_bytes());
        let mut key_bytes = [0_u8; KEY_BYTES];
        hkdf.expand(CREDENTIAL_CIPHER_CONTEXT.as_bytes(), &mut key_bytes)
            .map_err(|_| SecurityError::Crypto)?;
        let key = Key::<Aes256Gcm>::from_slice(&key_bytes).to_owned();
        Ok(Self { key })
    }

    /// Encrypts plaintext and returns base64(`nonce || ciphertext || tag`).
    pub fn encrypt(&self, plaintext: &str) -> Result<String, SecurityError> {
        let cipher = Aes256Gcm::new(&self.key);
        let mut nonce_bytes = [0_u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|_| SecurityError::Crypto)?;
        let mut payload = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ciphertext);
        Ok(STANDARD.encode(payload))
    }

    /// Decrypts a value produced by [`encrypt`](CredentialCipher::encrypt).
    ///
    /// Returns [`SecurityError::InvalidEncodedValue`] for malformed input and
    /// [`SecurityError::Crypto`] for authentication failures (tampering or wrong key).
    pub fn decrypt(&self, encoded: &str) -> Result<String, SecurityError> {
        let payload = STANDARD
            .decode(encoded)
            .map_err(|_| SecurityError::InvalidEncodedValue)?;
        if payload.len() <= NONCE_BYTES {
            return Err(SecurityError::InvalidEncodedValue);
        }
        let (nonce_bytes, ciphertext) = payload.split_at(NONCE_BYTES);
        let cipher = Aes256Gcm::new(&self.key);
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| SecurityError::Crypto)?;
        String::from_utf8(plaintext).map_err(|_| SecurityError::Crypto)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &str = "test-credential-secret-change-before-production-32b";

    #[test]
    fn encrypt_round_trips() {
        let cipher = CredentialCipher::from_secret(TEST_SECRET).expect("cipher");
        let secret = "s3cr3t-device-password";
        let encoded = cipher.encrypt(secret).expect("encrypt");
        assert_ne!(encoded, secret);
        assert_eq!(cipher.decrypt(&encoded).expect("decrypt"), secret);
    }

    #[test]
    fn distinct_nonces_produce_distinct_ciphertexts() {
        let cipher = CredentialCipher::from_secret(TEST_SECRET).expect("cipher");
        let first = cipher.encrypt("same-input").expect("encrypt");
        let second = cipher.encrypt("same-input").expect("encrypt");
        assert_ne!(first, second);
    }

    #[test]
    fn rejects_short_secret() {
        assert!(CredentialCipher::from_secret("too-short").is_err());
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let cipher = CredentialCipher::from_secret(TEST_SECRET).expect("cipher");
        let encoded = cipher.encrypt("payload").expect("encrypt");
        let mut raw = STANDARD.decode(&encoded).expect("decode");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = STANDARD.encode(raw);
        assert!(cipher.decrypt(&tampered).is_err());
    }

    #[test]
    fn rejects_malformed_input() {
        let cipher = CredentialCipher::from_secret(TEST_SECRET).expect("cipher");
        assert!(cipher.decrypt("not-base64!!!").is_err());
        assert!(cipher.decrypt("").is_err());
    }

    #[test]
    fn distinct_secrets_cannot_cross_decrypt() {
        let cipher_a = CredentialCipher::from_secret(TEST_SECRET).expect("cipher a");
        let cipher_b =
            CredentialCipher::from_secret("another-credential-secret-value-32-bytes-minimum")
                .expect("cipher b");
        let encoded = cipher_a.encrypt("payload").expect("encrypt");
        assert!(cipher_b.decrypt(&encoded).is_err());
    }
}
