use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginRequest {
    #[serde(default)]
    pub reauthenticate: bool,
    pub tenant_code: String,
    pub username: String,
    pub password: String,
    pub code: String,
    pub captcha_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizationRequest {
    pub captcha_id: Option<String>,
    pub encrypted_code: Option<String>,
    pub encrypted_password: Option<String>,
    pub scope: String,
    pub auth_mode: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationView {
    pub authorization_token: String,
    pub authorization_token_expires_at: i64,
    pub auth_mode: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptchaView {
    pub image: String,
    pub id: String,
    pub expires_at: i64,
    pub length: u8,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginSessionView {
    pub session_id: String,
    pub expires_at: i64,
    pub cookie_name: String,
}

#[derive(Debug, Serialize)]
pub struct LogoutView {
    pub message: String,
}

/// Response for the session activity heartbeat (`POST /auth/activity`). Mirrors the frontend
/// `activity-tracker` contract exactly: the current absolute expiry, whether the caller's
/// authorization version has drifted from the persisted snapshot (prompting a client-side resync),
/// and the configured idle timeout so the client can size its heartbeat interval.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionActivityView {
    pub expires_at: i64,
    pub authz_changed: bool,
    pub session_idle_timeout_seconds: u64,
}

#[derive(Debug, Clone)]
pub struct CurrentSession {
    /// 仅在本次验证期间复用，影子会话必须替换为被访问用户。
    pub(crate) subject: crate::domain::iam::IamUserRecord,
    pub shadow_id: Option<uuid::Uuid>,
    pub lock_password_set: bool,
    pub screen_lock_id: Option<String>,
    pub login_ip: Option<String>,
    pub password_changed_at: i64,
    pub session_epoch: i64,
    pub tenant_id: Option<uuid::Uuid>,
    pub session_id: String,
    pub user_id: String,
    pub authz_version_snapshot: i64,
    /// Session creation epoch millis; used to cap the sliding idle window at the absolute TTL.
    pub created_at: i64,
    /// Current absolute expiry epoch millis persisted for this session.
    pub expires_at: i64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CaptchaRecord {
    pub code_hash: String,
    pub expires_at: i64,
}
