use std::collections::HashSet;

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
    ASSET_TRANSFER_EXECUTE_PREFIX, ASSET_TRANSFER_REQUEST, ASSET_TRANSFER_REVIEW_PREFIX,
};
use crate::service::auth::AuthService;
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    after: Option<Uuid>,
    limit: Option<u16>,
}

pub(super) async fn list(
    State(state): State<AppState>,
    Query(page): Query<Page>,
) -> Result<Json<ApiResponse<Vec<Value>>>, AppError> {
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(AppError::BadRequest("分页数量须在 1 至 100 之间".into()));
    }
    let mut tx = state.data_access.database().begin().await?;
    let result = sqlx::query_scalar("SELECT * FROM api.list_department_asset_transfers($1,$2)")
        .bind(page.after)
        .bind(i32::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(transfer_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(result)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Target {
    device_id: String,
    ownership_version: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Request {
    target_department_id: String,
    owner_id: String,
    devices: Vec<Target>,
    reason: String,
    op_token: String,
}

pub(super) async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<Request>,
) -> Result<Json<ApiResponse<Uuid>>, AppError> {
    let department = normalize_identifier(&req.target_department_id, "目标部门", 64)?;
    let owner = normalize_identifier(&req.owner_id, "接收人", 64)?;
    let reason = normalize_required_single_line(&req.reason, "转移原因", 256)?;
    if !(1..=100).contains(&req.devices.len()) {
        return Err(AppError::BadRequest("每单须含 1 至 100 台设备".into()));
    }
    let mut ids = Vec::with_capacity(req.devices.len());
    let mut versions = Vec::with_capacity(req.devices.len());
    let mut seen = HashSet::new();
    for target in req.devices {
        let id = normalize_identifier(&target.device_id, "设备 ID", 64)?;
        if target.ownership_version < 1 || !seen.insert(id.clone()) {
            return Err(AppError::BadRequest(
                "设备须唯一且归属版本须为正整数".into(),
            ));
        }
        ids.push(id);
        versions.push(target.ownership_version);
    }
    AuthService::new(state.clone())
        .consume_op_token(&headers, &req.op_token, ASSET_TRANSFER_REQUEST)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let ticket = sqlx::query_scalar("SELECT api.request_department_asset_transfer($1,$2,$3,$4,$5)")
        .bind(department)
        .bind(owner)
        .bind(ids)
        .bind(versions)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(transfer_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(ticket)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Review {
    slot: String,
    approve: bool,
    reason: String,
    op_token: String,
}

pub(super) async fn review(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<Review>,
) -> Result<Json<ApiResponse<String>>, AppError> {
    if !matches!(req.slot.as_str(), "manager" | "admin") {
        return Err(AppError::BadRequest(
            "请选择目标部门主管或租户管理员审批".into(),
        ));
    }
    let reason = normalize_required_single_line(&req.reason, "审批意见", 256)?;
    let scope = format!(
        "{ASSET_TRANSFER_REVIEW_PREFIX}{id}:{}:{}",
        req.slot, req.approve
    );
    AuthService::new(state.clone())
        .consume_op_token(&headers, &req.op_token, &scope)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let status = sqlx::query_scalar("SELECT api.review_department_asset_transfer($1,$2,$3,$4)")
        .bind(id)
        .bind(req.slot)
        .bind(req.approve)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(transfer_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(status)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Execute {
    op_token: String,
}

pub(super) async fn execute(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<Execute>,
) -> Result<Json<ApiResponse<i32>>, AppError> {
    let scope = format!("{ASSET_TRANSFER_EXECUTE_PREFIX}{id}");
    AuthService::new(state.clone())
        .consume_op_token(&headers, &req.op_token, &scope)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let count = sqlx::query_scalar("SELECT api.execute_department_asset_transfer($1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(transfer_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(count)))
}

fn transfer_error(error: sqlx::Error) -> AppError {
    match error
        .as_database_error()
        .and_then(|db| db.code())
        .as_deref()
    {
        Some("42501") => AppError::Forbidden("当前身份无法处理该转移工单".into()),
        Some("AD409" | "P0002" | "23514") => {
            AppError::Conflict("工单、审批资格或设备归属已变化".into())
        }
        Some("22023") => AppError::BadRequest("请选择有效的目标部门、接收人及设备".into()),
        _ => error.into(),
    }
}
