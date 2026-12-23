use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::input::{normalize_identifier, normalize_required_single_line};
use crate::security::op_token_scope::{
    ASSET_CAPABILITY_APPROVE_PREFIX, ASSET_CAPABILITY_CLOSE_PREFIX, ASSET_CAPABILITY_ISSUE,
};
use crate::service::auth::AuthService;
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    after: Option<Uuid>,
}

pub(super) async fn list(
    State(state): State<AppState>,
    Query(page): Query<Page>,
) -> Result<Json<ApiResponse<Value>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let result = sqlx::query_scalar("SELECT api.my_asset_capabilities($1)")
        .bind(page.after)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(result)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Request {
    kind: String,
    device: String,
    partner: String,
    action: String,
    #[serde(default)]
    protocol: String,
    minutes: i32,
    reason: String,
    op_token: String,
}

pub(super) async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<Request>,
) -> Result<Json<ApiResponse<Uuid>>, AppError> {
    let device = normalize_identifier(&req.device, "设备 ID", 64)?;
    let partner = normalize_identifier(&req.partner, "成员 ID", 64)?;
    let reason = normalize_required_single_line(&req.reason, "申请原因", 256)?;
    let limit = match req.kind.as_str() {
        "delegation" => 10080,
        "work_order" => 1440,
        _ => return Err(AppError::BadRequest("请选择用户委托或工单".into())),
    };
    if !(1..=limit).contains(&req.minutes)
        || !matches!(
            (req.action.as_str(), req.protocol.as_str()),
            ("read", "") | ("connect", "ssh" | "rdp" | "telnet" | "vnc")
        )
    {
        return Err(AppError::BadRequest(
            "授权动作、连接协议或有效期无效".into(),
        ));
    }
    AuthService::new(state.clone())
        .consume_op_token(&headers, &req.op_token, ASSET_CAPABILITY_ISSUE)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let id = sqlx::query_scalar("SELECT api.create_asset_capability($1,$2,$3,$4,$5,$6,$7)")
        .bind(req.kind)
        .bind(device)
        .bind(partner)
        .bind(req.action)
        .bind(req.protocol)
        .bind(req.minutes)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(capability_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(id)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Decision {
    reason: String,
    op_token: String,
}

pub(super) async fn approve(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<Decision>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    change(state, headers, id, true, req).await
}

pub(super) async fn close(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<Decision>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    change(state, headers, id, false, req).await
}

async fn change(
    state: AppState,
    headers: HeaderMap,
    id: Uuid,
    approve: bool,
    req: Decision,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    let reason = normalize_required_single_line(&req.reason, "处理原因", 256)?;
    let prefix = if approve {
        ASSET_CAPABILITY_APPROVE_PREFIX
    } else {
        ASSET_CAPABILITY_CLOSE_PREFIX
    };
    AuthService::new(state.clone())
        .consume_op_token(&headers, &req.op_token, &format!("{prefix}{id}"))
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let changed = sqlx::query_scalar("SELECT api.change_asset_capability($1,$2,$3)")
        .bind(id)
        .bind(approve)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(capability_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(changed)))
}

fn capability_error(error: sqlx::Error) -> AppError {
    match error
        .as_database_error()
        .and_then(|db| db.code())
        .as_deref()
    {
        Some("42501") => AppError::Forbidden("当前身份、设备或授权状态不允许此操作".into()),
        Some("22023") => AppError::BadRequest("临时授权参数无效".into()),
        _ => error.into(),
    }
}
