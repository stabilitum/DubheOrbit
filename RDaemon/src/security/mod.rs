pub mod api_catalog;
pub(crate) mod audit_context;
pub mod authz;
pub mod captcha;
pub mod cipher;
pub mod connection_target;
pub mod crypto;
pub mod input;
pub mod jwe;
pub mod op_token_scope;
pub mod panel_origin;

use thiserror::Error;

pub const MIN_SECRET_BYTES: usize = 32;
pub const SESSION_TOKEN_BYTES: usize = 32;
pub const CAPTCHA_ID_BYTES: usize = 16;
pub const CAPTCHA_MIN_LENGTH: usize = 4;
pub const CAPTCHA_MAX_LENGTH: usize = 8;
pub const MAIN_SESSION_CONTEXT: &str = "main-session";
pub const CAPTCHA_CONTEXT: &str = "captcha";
pub const OP_TOKEN_CONTEXT: &str = "op-token";
pub const INVITATION_CODE_CONTEXT: &str = "invitation-code";
/// 将录像回放 capability 的 HMAC 与 IdentityExecutor Ticket、op-token 分隔。
pub const PLAYBACK_TOKEN_CONTEXT: &str = "recording-playback-token";
/// HKDF info string separating the credential-encryption key from any other derived key material.
pub const CREDENTIAL_CIPHER_CONTEXT: &str = "adms-v1:credential-cipher:aes-256-gcm";

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("invalid security configuration: {0}")]
    Config(&'static str),
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("invalid encoded security value")]
    InvalidEncodedValue,
}
