use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query, State},
};
use serde::Deserialize;

use crate::domain::auth::{
    AuthorizationRequest, AuthorizationView, CaptchaView, LoginRequest, LoginSessionView,
    LogoutView, SessionActivityView,
};
use crate::domain::iam::{CheckUsernameView, RegisterRequest, RegisterResultView};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::auth::AuthService;
use crate::state::AppState;

/// Query parameters for the username-availability probe.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckUsernameQuery {
    tenant_code: String,
    username: String,
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/captcha", get(captcha))
        .route("/register-captcha", get(register_captcha))
        .route("/check-username", get(check_username))
        .route("/register", post(register))
        .route("/invitation-preview", post(preview_invitation))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/session-status", get(session_status))
        .route("/screen-lock", post(lock_screen))
        .route("/screen-lock-password", post(set_screen_lock))
        .route("/screen-unlock", post(unlock_screen))
        .route("/session-refresh", post(session_refresh))
        .route("/activity", post(activity))
        .route("/authorize", post(authorize))
        .layer(DefaultBodyLimit::max(64 * 1024))
}

/// Extracts the trusted client IP from the Nginx-set `X-Real-IP` header. The client-appendable
/// `X-Forwarded-For` is intentionally never used for security decisions.
fn trusted_client_ip(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
}

// 复用鉴权中间件已校验的身份，不读取档案、不刷新会话或签发 Cookie。
async fn session_status(
    State(state): State<AppState>,
    axum::Extension(principal): axum::Extension<crate::domain::iam::AuthorizedPrincipal>,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let revision: Option<String> = sqlx::query_scalar("SELECT api.workspace_revision()")
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    let status = serde_json::json!({
        "lockPasswordSet": principal.lock_password_set,
        "screenLockId": principal.screen_lock_id,
        "authzVersion": principal.authz_version,
        "workspaceRevision": revision.ok_or(AppError::Unauthorized)?,
        "expiresAt": principal.session_expires_at
    });
    let store = state.data_access.redis();
    let seconds = principal
        .session_expires_at
        .saturating_sub(crate::time::now_epoch_millis())
        / 1000;
    if store.is_enabled()
        && let Some(ttl) = u64::try_from(seconds)
            .ok()
            .and_then(std::num::NonZeroU64::new)
        && let Ok(key) = store.key(&["online", &principal.session_id])
    {
        // 在线索引允许短暂缺失；会话授权始终使用执行器的实时判断。
        let _ = store.set_json(&key, &status, ttl).await;
    }
    Ok(Json(ApiResponse::ok(status)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LockPassword {
    current_password: String,
    lock_password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Unlock {
    marker: uuid::Uuid,
    lock_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LockRequest {
    marker: uuid::Uuid,
}

async fn lock_screen(
    State(state): State<AppState>,
    axum::Extension(principal): axum::Extension<crate::domain::iam::AuthorizedPrincipal>,
    Json(form): Json<LockRequest>,
) -> Result<Json<ApiResponse<String>>, AppError> {
    let marker = AuthService::new(state)
        .identity_executor()
        .lock_session_screen(&principal.session_id, form.marker)
        .await?;
    Ok(Json(ApiResponse::ok(marker)))
}

async fn set_screen_lock(
    State(state): State<AppState>,
    axum::Extension(principal): axum::Extension<crate::domain::iam::AuthorizedPrincipal>,
    Json(form): Json<LockPassword>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    crate::security::input::validate_password_strength(&form.lock_password)?;
    AuthService::new(state)
        .identity_executor()
        .screen_lock(
            &principal.session_id,
            &form.lock_password,
            Some(&form.current_password),
            None,
        )
        .await?;
    Ok(Json(ApiResponse::ok(true)))
}

async fn unlock_screen(
    State(state): State<AppState>,
    axum::Extension(principal): axum::Extension<crate::domain::iam::AuthorizedPrincipal>,
    Json(form): Json<Unlock>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    AuthService::new(state)
        .identity_executor()
        .screen_lock(
            &principal.session_id,
            &form.lock_password,
            None,
            Some(form.marker),
        )
        .await?;
    Ok(Json(ApiResponse::ok(true)))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CaptchaQuery {
    #[serde(default)]
    reauthenticate: bool,
}

async fn captcha(
    Query(query): Query<CaptchaQuery>,
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<CaptchaView>>, AppError> {
    let service = AuthService::new(state);
    let view = if query.reauthenticate {
        service.captcha(true).await?
    } else {
        service.login_captcha().await?
    };
    Ok(Json(ApiResponse::ok(view)))
}

async fn register_captcha(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<CaptchaView>>, AppError> {
    let enabled = state.config.backend.auth.captcha.enabled;
    let service = AuthService::new(state);
    Ok(Json(ApiResponse::ok(service.captcha(enabled).await?)))
}

async fn check_username(
    State(state): State<AppState>,
    request_headers: HeaderMap,
    Query(params): Query<CheckUsernameQuery>,
) -> Result<Json<ApiResponse<CheckUsernameView>>, AppError> {
    let client_ip = trusted_client_ip(&request_headers);
    let service = AuthService::new(state);
    let exists = service
        .username_exists(&params.tenant_code, &params.username, client_ip)
        .await?;
    Ok(Json(ApiResponse::ok(CheckUsernameView { exists })))
}

async fn register(
    State(state): State<AppState>,
    request_headers: HeaderMap,
    Json(request): Json<RegisterRequest>,
) -> Result<Json<ApiResponse<RegisterResultView>>, AppError> {
    let client_ip = trusted_client_ip(&request_headers);
    let result = AuthService::new(state).register(request, client_ip).await?;
    Ok(Json(ApiResponse::ok(result)))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PreviewInvitation {
    invitation_code: String,
}

async fn preview_invitation(
    State(state): State<AppState>,
    Json(input): Json<PreviewInvitation>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    if input.invitation_code.is_empty() || input.invitation_code.len() > 256 {
        return Ok(Json(ApiResponse::ok(false)));
    }
    let hash = AuthService::new(state.clone()).invitation_code_hash(&input.invitation_code)?;
    let mut tx = state.data_access.database().begin().await?;
    let valid = sqlx::query_scalar::<_, bool>("SELECT api.preview_registration_invitation($1)")
        .bind(hash)
        .fetch_one(&mut *tx)
        .await?;
    tx.rollback().await?;
    Ok(Json(ApiResponse::ok(valid)))
}

async fn login(
    State(state): State<AppState>,
    request_headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> Result<(HeaderMap, Json<ApiResponse<LoginSessionView>>), AppError> {
    let client_ip = trusted_client_ip(&request_headers);
    let service = AuthService::new(state);
    let issued = service.login(request, client_ip).await?;
    service.logout(&request_headers).await?;
    let response_headers = service.session_cookie_headers(Some(&issued.raw_session_token))?;
    Ok((response_headers, Json(ApiResponse::ok(issued.view))))
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<(HeaderMap, Json<ApiResponse<LogoutView>>), AppError> {
    let service = AuthService::new(state);
    let payload = service.logout(&headers).await?;
    let response_headers = service.session_cookie_headers(None)?;
    Ok((response_headers, Json(ApiResponse::ok(payload))))
}

async fn session_refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<(HeaderMap, Json<ApiResponse<LoginSessionView>>), AppError> {
    let service = AuthService::new(state);
    let (response_headers, view) = service.refresh(&headers).await?;
    Ok((response_headers, Json(ApiResponse::ok(view))))
}

async fn activity(
    State(state): State<AppState>,
    axum::Extension(principal): axum::Extension<crate::domain::iam::AuthorizedPrincipal>,
) -> Result<Json<ApiResponse<SessionActivityView>>, AppError> {
    let service = AuthService::new(state);
    Ok(Json(ApiResponse::ok(
        service.record_activity(&principal).await?,
    )))
}

async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AuthorizationRequest>,
) -> Result<Json<ApiResponse<AuthorizationView>>, AppError> {
    let service = AuthService::new(state);
    Ok(Json(ApiResponse::ok(
        service.authorize(&headers, request).await?,
    )))
}
