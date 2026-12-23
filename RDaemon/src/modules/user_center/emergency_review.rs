use super::business_consent::Page;
use crate::{
    error::AppError,
    response::ApiResponse,
    security::{input::normalize_required_single_line, op_token_scope::EMERGENCY_FINDING_PREFIX},
    service::auth::AuthService,
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

type Reply = Result<Json<ApiResponse<Value>>, AppError>;
fn review_error(e: sqlx::Error) -> AppError {
    match e.as_database_error().and_then(|db| db.code()).as_deref() {
        Some("42501") => AppError::Forbidden("当前账号没有独立复核职责".into()),
        Some("P0002") => AppError::NotFound("未找到分派给本人的复核记录".into()),
        Some("P0001" | "23505") => {
            AppError::Conflict("访问尚未结束或结论已提交，请刷新记录".into())
        }
        Some("22023") => AppError::BadRequest("复核参数无效".into()),
        _ => AppError::from(e),
    }
}
pub(super) async fn list(State(state): State<AppState>, Query(q): Query<Page>) -> Reply {
    let (limit, offset) = q.bounds()?;
    let mut tx = state.data_access.database().begin().await?;
    let page = sqlx::query_scalar("SELECT api.my_emergency_reviews($1,$2)")
        .bind(limit)
        .bind(offset)
        .fetch_one(&mut *tx)
        .await
        .map_err(review_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(page)))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Finding {
    outcome: String,
    note: String,
    op_token: String,
}
pub(super) async fn record(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(q): Json<Finding>,
) -> Reply {
    if !matches!(q.outcome.as_str(), "verified" | "escalated") {
        return Err(AppError::BadRequest("未知复核结论".into()));
    }
    let note = normalize_required_single_line(&q.note, "复核说明", 2048)?;
    if note.chars().count() > 512 {
        return Err(AppError::BadRequest("复核说明最多 512 个字符".into()));
    }
    let digest = Sha256::digest(format!("{id}\0{}\0{note}", q.outcome).as_bytes());
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &q.op_token,
            &format!("{EMERGENCY_FINDING_PREFIX}{digest:x}"),
        )
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.record_emergency_finding($1,$2,$3)")
        .bind(id)
        .bind(q.outcome)
        .bind(note)
        .execute(&mut *tx)
        .await
        .map_err(review_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(Value::Null)))
}
