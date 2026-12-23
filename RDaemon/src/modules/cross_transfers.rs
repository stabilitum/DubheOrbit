use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::{
    error::AppError,
    response::ApiResponse,
    security::input::{normalize_identifier, normalize_required_single_line},
    service::auth::AuthService,
    state::AppState,
};

pub(super) fn platform_routes() -> Router<AppState> {
    Router::new()
        .route("/cross-transfers", get(list).post(create))
        .route("/cross-transfers/{id}/execute", post(execute))
        .route("/cross-transfers/{id}/cancel", post(cancel))
}

pub(super) fn tenant_routes() -> Router<AppState> {
    Router::new()
        .route("/cross-transfers", get(list))
        .route("/cross-transfers/{id}/review", post(review))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    after: Option<Uuid>,
    limit: Option<u16>,
}

async fn list(
    State(state): State<AppState>,
    Query(page): Query<Page>,
) -> Result<Json<ApiResponse<Vec<Value>>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let rows = sqlx::query_scalar("SELECT * FROM api.cross_transfer_page($1,$2)")
        .bind(page.after)
        .bind(i32::from(page.limit.unwrap_or(25)))
        .fetch_all(&mut *tx)
        .await
        .map_err(map_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(rows)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    source: String,
    destination: String,
    device_id: String,
    department_id: String,
    owner_id: String,
    reason: String,
    op_token: String,
}

async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<Request>,
) -> Result<Json<ApiResponse<Uuid>>, AppError> {
    if !crate::service::auth::valid_tenant_code(&input.source)
        || !crate::service::auth::valid_tenant_code(&input.destination)
    {
        return Err(AppError::BadRequest("请输入有效的来源和目标租户 ID".into()));
    }
    let device = normalize_identifier(&input.device_id, "来源设备", 64)?;
    let dept = normalize_identifier(&input.department_id, "目标部门", 64)?;
    let owner = normalize_identifier(&input.owner_id, "目标负责人", 64)?;
    let reason = normalize_required_single_line(&input.reason, "转移原因", 256)?;
    let purpose = format!(
        "asset.cross.request:{}:{}",
        input.source.to_ascii_lowercase(),
        input.destination.to_ascii_lowercase()
    );
    AuthService::new(state.clone())
        .consume_op_token(&headers, &input.op_token, &purpose)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let ticket=sqlx::query_scalar("SELECT api.open_cross_transfer(s.id,d.id,$3,$4,$5,$6)
        FROM data.tenants s CROSS JOIN data.tenants d WHERE lower(s.code COLLATE \"C\")=lower($1 COLLATE \"C\")
        AND lower(d.code COLLATE \"C\")=lower($2 COLLATE \"C\")")
        .bind(input.source).bind(input.destination).bind(device).bind(dept).bind(owner).bind(reason)
        .fetch_optional(&mut *tx).await.map_err(map_error)?.ok_or_else(||AppError::NotFound("租户不存在".into()))?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(ticket)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Review {
    approve: bool,
    reason: String,
    op_token: String,
}

async fn review(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Review>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    let reason = normalize_required_single_line(&input.reason, "审批意见", 256)?;
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &input.op_token,
            &format!("asset.cross.review:{id}:{}", input.approve),
        )
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.review_cross_transfer($1,$2,$3)")
        .bind(id)
        .bind(input.approve)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(true)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Execution {
    op_token: String,
}

async fn execute(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Execution>,
) -> Result<Json<ApiResponse<String>>, AppError> {
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &input.op_token,
            &format!("asset.cross.execute:{id}"),
        )
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let device = sqlx::query_scalar("SELECT api.execute_cross_transfer($1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(device)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Cancellation {
    reason: String,
    op_token: String,
}

async fn cancel(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Cancellation>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    let reason = normalize_required_single_line(&input.reason, "撤回原因", 256)?;
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &input.op_token,
            &format!("asset.cross.cancel:{id}"),
        )
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.cancel_cross_transfer($1,$2)")
        .bind(id)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(true)))
}

fn map_error(error: sqlx::Error) -> AppError {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("42501") => AppError::Forbidden("当前账号没有此项交接权限".into()),
        Some("AD409" | "P0002" | "23505" | "23514") => {
            AppError::Conflict("交接对象、工单或审批状态已变化".into())
        }
        Some("22023") => AppError::BadRequest("交接参数无效".into()),
        _ => error.into(),
    }
}
