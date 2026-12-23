use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::input::{normalize_identifier, normalize_required_single_line};
use crate::security::op_token_scope::ASSET_CLAIM_PREFIX;
use crate::service::auth::AuthService;
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ClaimPage {
    after: Option<String>,
    limit: Option<u16>,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub(super) struct ClaimableDevice {
    id: String,
    name: String,
    ownership_version: i64,
}

pub(super) async fn claimable(
    State(state): State<AppState>,
    Query(page): Query<ClaimPage>,
) -> Result<Json<ApiResponse<Vec<ClaimableDevice>>>, AppError> {
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(AppError::BadRequest("分页数量须在 1 至 100 之间".into()));
    }
    let after = page
        .after
        .as_deref()
        .map(|id| normalize_identifier(id, "设备 ID", 64))
        .transpose()?;
    let mut tx = state.data_access.database().begin().await?;
    let devices = sqlx::query_as(
        "SELECT d.id,d.name,d.ownership_version FROM data.current_device_scope s
         JOIN data.devices d ON (d.tenant_id,d.id)=(s.tenant_id,s.device_id)
         WHERE s.action='claim' AND NOT d.escalated
           AND EXISTS (SELECT FROM data.principal_effective_apis p
             WHERE p.user_id=nullif(current_setting('adms.actor_id',true),'')
               AND p.api_code='GET:/api/v1/my-assets/devices/claimable')
           AND d.orphaned_at > statement_timestamp()-interval '30 days'
           AND ($1::text IS NULL OR d.id>$1) ORDER BY d.id LIMIT $2",
    )
    .bind(after)
    .bind(i64::from(limit))
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(devices)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ClaimRequest {
    ownership_version: i64,
    op_token: String,
}

pub(super) async fn claim(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<ClaimRequest>,
) -> Result<Json<ApiResponse<i64>>, AppError> {
    let id = normalize_identifier(&id, "设备 ID", 64)?;
    if request.ownership_version < 1 {
        return Err(AppError::BadRequest("归属版本须为正整数".into()));
    }
    let token = normalize_required_single_line(&request.op_token, "操作票据", 512)?;
    let scope = format!("{ASSET_CLAIM_PREFIX}{id}:{}", request.ownership_version);
    AuthService::new(state.clone())
        .consume_op_token(&headers, &token, &scope)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let version = sqlx::query_scalar("SELECT api.claim_orphan_device($1,$2)")
        .bind(id)
        .bind(request.ownership_version)
        .fetch_one(&mut *tx)
        .await
        .map_err(claim_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(version)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct TransferRequest {
    ownership_version: i64,
    previous_owner_id: String,
    owner_id: String,
    reason: String,
    op_token: String,
}

pub(super) async fn transfer(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<TransferRequest>,
) -> Result<Json<ApiResponse<i64>>, AppError> {
    let id = normalize_identifier(&id, "设备 ID", 64)?;
    if request.ownership_version < 1 {
        return Err(AppError::BadRequest("归属版本须为正整数".into()));
    }
    let previous = normalize_identifier(&request.previous_owner_id, "原负责人", 64)?;
    let owner = normalize_identifier(&request.owner_id, "新负责人", 64)?;
    let reason = normalize_required_single_line(&request.reason, "转移原因", 256)?;
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &request.op_token,
            crate::security::op_token_scope::ASSETS_DEVICE_UPDATE,
        )
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let version = sqlx::query_scalar("SELECT api.transfer_device_owner($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(request.ownership_version)
        .bind(previous)
        .bind(owner)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| {
            match error
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref()
            {
                Some("42501") => AppError::Forbidden("当前账号无法转移该资产".into()),
                Some("AD409" | "P0002") => AppError::Conflict("资产归属已变化，请刷新".into()),
                Some("22023") => AppError::BadRequest("请选择本部门有效成员并填写转移原因".into()),
                _ => error.into(),
            }
        })?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(version)))
}

fn claim_error(error: sqlx::Error) -> AppError {
    match error
        .as_database_error()
        .and_then(|db| db.code())
        .as_deref()
    {
        Some("42501") => AppError::Forbidden("无设备认领权限".into()),
        Some("P0002") => AppError::Conflict("设备已不可认领，请刷新列表".into()),
        _ => error.into(),
    }
}
