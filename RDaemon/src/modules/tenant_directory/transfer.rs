use super::ResultPage;
use crate::{
    error::AppError,
    response::ApiResponse,
    security::{input::normalize_required_single_line, op_token_scope::CUSTOMER_TRANSFER_PREFIX},
    service::auth::{AuthService, valid_tenant_code},
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Transfer {
    assignment_revision: String,
    recipient: String,
    reason: String,
    op_token: String,
}

pub(super) async fn change(
    State(state): State<AppState>,
    Path(code): Path<String>,
    headers: HeaderMap,
    Json(input): Json<Transfer>,
) -> ResultPage {
    if !valid_tenant_code(&code) {
        return Err(AppError::BadRequest("客户代码无效".into()));
    }
    let revision = input
        .assignment_revision
        .parse::<i64>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| AppError::BadRequest("归属版本无效".into()))?;
    let recipient = normalize_required_single_line(&input.recipient, "接收人", 128)?;
    let reason = normalize_required_single_line(&input.reason, "转交原因", 256)?;
    let scope = format!(
        "{CUSTOMER_TRANSFER_PREFIX}{}:{revision}",
        code.to_ascii_lowercase()
    );
    AuthService::new(state.clone())
        .consume_op_token(&headers, &input.op_token, &scope)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let next: i64 = sqlx::query_scalar("SELECT api.transfer_customer_asset($1,$2,$3,$4)")
        .bind(code)
        .bind(revision)
        .bind(recipient)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(
            |e| match e.as_database_error().and_then(|db| db.code()).as_deref() {
                Some("42501") => AppError::Forbidden("客户或接收人不在当前转交范围内".into()),
                Some("P0001") => AppError::Conflict("客户归属已变更，请刷新后重试".into()),
                Some("22023") => AppError::BadRequest("接收人未变更或转交参数无效".into()),
                _ => AppError::from(e),
            },
        )?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(
        serde_json::json!({"assignmentRevision":next.to_string()}),
    )))
}
