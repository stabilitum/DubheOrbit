use super::{Page, ResultPage, tenant_change_error};
use crate::{error::AppError, response::ApiResponse, service::auth::AuthService, state::AppState};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

fn request_error(error: sqlx::Error) -> AppError {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("42501") => AppError::Forbidden("当前账号没有相应的改码申请权限".into()),
        Some("P0002") => AppError::NotFound("申请不存在".into()),
        Some("P0001") => AppError::Conflict("申请或租户状态已变化，请刷新后重试".into()),
        _ => tenant_change_error(error),
    }
}

pub(super) async fn list(State(state): State<AppState>, Query(page): Query<Page>) -> ResultPage {
    let (limit, offset) = page.bounds()?;
    let mut tx = state.data_access.database().begin().await?;
    let page: Value = sqlx::query_scalar("SELECT api.tenant_code_requests($1,$2)")
        .bind(limit as i32)
        .bind(offset as i32)
        .fetch_one(&mut *tx)
        .await
        .map_err(request_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(page)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Proposal {
    old_code: String,
    new_code: String,
    reason: String,
}

pub(super) async fn submit(
    State(state): State<AppState>,
    Json(proposal): Json<Proposal>,
) -> ResultPage {
    let mut tx = state.data_access.database().begin().await?;
    let id: Uuid = sqlx::query_scalar("SELECT api.request_tenant_code($1,$2,$3)")
        .bind(proposal.old_code)
        .bind(proposal.new_code)
        .bind(proposal.reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(request_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"id":id}))))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CustomerProposal {
    assignment_revision: String,
    new_code: String,
    reason: String,
}

pub(super) async fn propose_customer(
    State(state): State<AppState>,
    Path(code): Path<String>,
    Json(input): Json<CustomerProposal>,
) -> ResultPage {
    if !crate::service::auth::valid_tenant_code(&code)
        || !crate::service::auth::valid_tenant_code(&input.new_code)
    {
        return Err(AppError::BadRequest("客户代码无效".into()));
    }
    let revision = input
        .assignment_revision
        .parse::<i64>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| AppError::BadRequest("归属版本无效".into()))?;
    let mut tx = state.data_access.database().begin().await?;
    let id: Uuid = sqlx::query_scalar("SELECT api.request_customer_code($1,$2,$3,$4)")
        .bind(code)
        .bind(input.new_code)
        .bind(input.reason)
        .bind(revision)
        .fetch_one(&mut *tx)
        .await
        .map_err(request_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"id":id}))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Withdrawal {
    reason: String,
}

pub(super) async fn withdraw(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(input): Json<Withdrawal>,
) -> ResultPage {
    resolve(&state, id, "withdraw", input.reason).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Review {
    approve: bool,
    reason: String,
    op_token: String,
}

pub(super) async fn review(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Review>,
) -> ResultPage {
    let action = if input.approve { "approve" } else { "reject" };
    let scope = format!(
        "{}{id}:{action}",
        crate::security::op_token_scope::PLATFORM_CODE_REVIEW_PREFIX
    );
    AuthService::new(state.clone())
        .consume_op_token(&headers, &input.op_token, &scope)
        .await?;
    resolve(&state, id, action, input.reason).await
}

async fn resolve(state: &AppState, id: Uuid, action: &str, reason: String) -> ResultPage {
    let mut tx = state.data_access.database().begin().await?;
    let result: String = sqlx::query_scalar("SELECT api.resolve_tenant_code_request($1,$2,$3)")
        .bind(id)
        .bind(action)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(request_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"state":result}))))
}
