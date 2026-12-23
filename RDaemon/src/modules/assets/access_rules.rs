use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use serde::Deserialize;

use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::op_token_scope::ASSETS_DEVICE_UPDATE;
use crate::service::auth::AuthService;
use crate::state::AppState;

pub(super) async fn read_policy(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let value = sqlx::query_scalar("SELECT api.read_self_grant_policy()")
        .fetch_one(&mut *tx)
        .await
        .map_err(rule_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(value)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SelfGrantPolicy {
    expected: bool,
    enabled: bool,
    op_token: String,
}

pub(super) async fn set_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(policy): Json<SelfGrantPolicy>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    AuthService::new(state.clone())
        .consume_op_token(&headers, &policy.op_token, ASSETS_DEVICE_UPDATE)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let value = sqlx::query_scalar("SELECT api.set_self_grant_policy($1,$2)")
        .bind(policy.expected)
        .bind(policy.enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(rule_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(value)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AccessRule {
    target_kind: String,
    target: String,
    user_id: String,
    action: String,
    remove: bool,
    reason: String,
    op_token: String,
}

pub(super) async fn grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(rule): Json<AccessRule>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    change_rule(state, headers, rule, "allow").await
}

pub(super) async fn deny(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(rule): Json<AccessRule>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    change_rule(state, headers, rule, "deny").await
}

async fn change_rule(
    state: AppState,
    headers: HeaderMap,
    rule: AccessRule,
    effect: &str,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    AuthService::new(state.clone())
        .consume_op_token(&headers, &rule.op_token, ASSETS_DEVICE_UPDATE)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let changed: bool =
        sqlx::query_scalar("SELECT api.change_asset_access_rule($1,$2,$3,$4,$5,$6,$7)")
            .bind(rule.target_kind)
            .bind(rule.target)
            .bind(rule.user_id)
            .bind(rule.action)
            .bind(effect)
            .bind(rule.remove)
            .bind(rule.reason)
            .fetch_one(&mut *tx)
            .await
            .map_err(rule_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(changed)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Revocation {
    reason: String,
    op_token: String,
}

pub(super) async fn revoke_creator(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(revocation): Json<Revocation>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    AuthService::new(state.clone())
        .consume_op_token(&headers, &revocation.op_token, ASSETS_DEVICE_UPDATE)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let changed: bool = sqlx::query_scalar("SELECT api.revoke_device_creator_grant($1,$2)")
        .bind(id)
        .bind(revocation.reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(rule_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(changed)))
}

fn rule_error(error: sqlx::Error) -> AppError {
    match error
        .as_database_error()
        .and_then(|db| db.code())
        .as_deref()
    {
        Some("22023") => AppError::BadRequest("授权对象、动作或原因无效".into()),
        Some("42501") => AppError::Forbidden("无权修改此项资产授权".into()),
        Some("40001") => AppError::Conflict("租户授权策略已变化，请重新读取后修改".into()),
        Some("P0002") => AppError::NotFound("成员或目标不存在".into()),
        _ => error.into(),
    }
}
