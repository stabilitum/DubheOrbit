use crate::{
    error::AppError, response::ApiResponse, security::crypto::hmac_token_hash, state::AppState,
};
use axum::{
    Json,
    extract::Extension,
    http::{HeaderMap, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;
use uuid::Uuid;

pub(super) const DIGEST_CONTEXT: &str = "personal-app-key-v1";
#[derive(Clone)]
pub(crate) struct Identity(Value);

/// 仅接受单个 HTTP Basic 应用凭据；此入口不接收人类主会话或 URL 参数。
pub(crate) async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    has_query: bool,
) -> Result<Identity, AppError> {
    if has_query || headers.contains_key(header::COOKIE) {
        return Err(AppError::Unauthorized);
    }
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (scheme, value) = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split_once(' '))
        .ok_or(AppError::Unauthorized)?;
    if values.next().is_some() || !scheme.eq_ignore_ascii_case("Basic") || value.len() != 108 {
        return Err(AppError::Unauthorized);
    }
    let decoded = STANDARD.decode(value).map_err(|_| AppError::Unauthorized)?;
    let (public, secret) = std::str::from_utf8(&decoded)
        .ok()
        .and_then(|s| s.split_once(':'))
        .ok_or(AppError::Unauthorized)?;
    if public.len() != 36
        || secret.len() != 43
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(AppError::Unauthorized);
    }
    let key = Uuid::parse_str(public).map_err(|_| AppError::Unauthorized)?;
    let digest = hmac_token_hash(
        &state.config.backend.session.op_token_secret,
        DIGEST_CONTEXT,
        secret,
    )?;
    let request_id = headers
        .get(crate::http::defense::REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok());
    let mut tx = state.data_access.database().begin().await?;
    let result =
        sqlx::query_scalar::<_, Option<Value>>("SELECT api.read_personal_app_identity($1,$2,$3)")
            .bind(key)
            .bind(digest)
            .bind(request_id)
            .fetch_one(&mut *tx)
            .await?
            .ok_or(AppError::Unauthorized)?;
    tx.commit().await?;
    Ok(Identity(result))
}

pub(super) async fn own_identity(Extension(identity): Extension<Identity>) -> super::Reply {
    Ok(Json(ApiResponse::ok(identity.0)))
}
