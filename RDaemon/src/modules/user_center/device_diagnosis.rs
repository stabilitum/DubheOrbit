use super::business_consent::Page;
use crate::{
    error::AppError,
    response::ApiResponse,
    security::{input::normalize_required_single_line, op_token_scope::DIAGNOSIS_ISSUE_PREFIX},
    service::auth::{AuthService, valid_tenant_code},
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

type Reply = Result<Json<ApiResponse<Value>>, AppError>;

pub(super) fn diagnosis_error(error: sqlx::Error) -> AppError {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("55P03") => AppError::Conflict("执行结果正在核对，请稍后重试".into()),
        Some("40001") => AppError::Conflict("报告或规则已变更，请重新核对".into()),
        Some("42501") => AppError::Forbidden("当前账号没有有效的设备诊断授权".into()),
        Some("P0002") => AppError::NotFound("设备或工单不存在".into()),
        Some("22023") => AppError::BadRequest("授权参数无效".into()),
        _ => AppError::from(error),
    }
}
pub(super) async fn list(State(state): State<AppState>, Query(q): Query<Page>) -> Reply {
    let (limit, offset) = q.bounds()?;
    let mut tx = state.data_access.database().begin().await?;
    let page: Value = sqlx::query_scalar("SELECT api.my_device_diagnoses($1,$2)")
        .bind(limit)
        .bind(offset)
        .fetch_one(&mut *tx)
        .await
        .map_err(diagnosis_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(page)))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Issue {
    device_id: String,
    operator_code: String,
    operator_login: String,
    reason: String,
    op_token: String,
}
pub(super) async fn issue(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(q): Json<Issue>,
) -> Reply {
    if !valid_tenant_code(&q.operator_code) {
        return Err(AppError::BadRequest("受托租户代码无效".into()));
    }
    let device = normalize_required_single_line(&q.device_id, "设备编号", 64)?;
    let login = normalize_required_single_line(&q.operator_login, "受托用户名", 128)?;
    let reason = normalize_required_single_line(&q.reason, "原因", 256)?;
    // NUL 不可出现在单行字段中，因此元组拼接无歧义。摘要限制了票据长度，也绑定了具体原因。
    let digest = Sha256::digest(
        format!(
            "{device}\0{}\0{login}\0{reason}",
            q.operator_code.to_ascii_lowercase()
        )
        .as_bytes(),
    );
    let auth = AuthService::new(state.clone());
    let session = auth.current_session(&headers).await?;
    auth.consume_op_token(
        &headers,
        &q.op_token,
        &format!("{DIAGNOSIS_ISSUE_PREFIX}{digest:x}"),
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    let id: Uuid = sqlx::query_scalar("SELECT api.issue_device_diagnosis($1,$2,$3,$4,$5,$6)")
        .bind(device)
        .bind(q.operator_code)
        .bind(login)
        .bind(reason)
        .bind(session.authz_version_snapshot)
        .bind(session.session_epoch)
        .fetch_one(&mut *tx)
        .await
        .map_err(diagnosis_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"id":id}))))
}
pub(super) async fn read(State(state): State<AppState>, Path(id): Path<Uuid>) -> Reply {
    let mut tx = state.data_access.database().begin().await?;
    let status = sqlx::query_scalar("SELECT api.read_device_diagnosis($1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(diagnosis_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(status)))
}
pub(super) async fn close(State(state): State<AppState>, Path(id): Path<Uuid>) -> Reply {
    let mut tx = state.data_access.database().begin().await?;
    let closed: bool = sqlx::query_scalar("SELECT api.close_device_diagnosis($1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(diagnosis_error)?;
    tx.commit().await?;
    if !closed {
        return Err(AppError::NotFound("工单不存在或已经关闭".into()));
    }
    Ok(Json(ApiResponse::ok(json!({"closed": true}))))
}
