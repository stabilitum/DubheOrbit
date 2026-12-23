use super::ResultPage;
use crate::{error::AppError, response::ApiResponse, state::AppState};
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cursor {
    before: Option<i64>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Followup {
    assignment_revision: String,
    note: String,
}

fn failure(error: sqlx::Error) -> AppError {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("42501") => AppError::Forbidden("客户不在当前跟进范围内".into()),
        Some("P0001") => AppError::Conflict("客户归属已变更，请重新打开跟进记录".into()),
        Some("22023") => AppError::BadRequest("跟进参数无效".into()),
        _ => AppError::from(error),
    }
}
pub(super) async fn list(
    State(state): State<AppState>,
    Path(code): Path<String>,
    Query(page): Query<Cursor>,
) -> ResultPage {
    if !crate::service::auth::valid_tenant_code(&code) || page.before.is_some_and(|n| n < 1) {
        return Err(AppError::BadRequest("客户代码或页码无效".into()));
    }
    let mut tx = state.data_access.database().begin().await?;
    let entries: Value = sqlx::query_scalar("SELECT api.customer_followups($1,$2)")
        .bind(code)
        .bind(page.before)
        .fetch_one(&mut *tx)
        .await
        .map_err(failure)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(entries)))
}
pub(super) async fn add(
    State(state): State<AppState>,
    Path(code): Path<String>,
    Json(input): Json<Followup>,
) -> ResultPage {
    if !crate::service::auth::valid_tenant_code(&code)
        || input.note.trim().is_empty()
        || input.note.chars().count() > 2000
    {
        return Err(AppError::BadRequest("客户代码或跟进内容无效".into()));
    }
    let revision = input
        .assignment_revision
        .parse::<i64>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| AppError::BadRequest("归属版本无效".into()))?;
    let mut tx = state.data_access.database().begin().await?;
    let id: String = sqlx::query_scalar("SELECT api.add_customer_followup($1,$2,$3)")
        .bind(code)
        .bind(revision)
        .bind(input.note)
        .fetch_one(&mut *tx)
        .await
        .map_err(failure)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({"id":id}))))
}
