use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::Value;

use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::input::{normalize_identifier, normalize_required_single_line};
use crate::service::auth::AuthService;
use crate::state::AppState;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/supervised-sessions", get(list))
        .route("/supervised-sessions/{id}/terminate", post(terminate))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    after: Option<String>,
}

async fn list(
    State(state): State<AppState>,
    Query(page): Query<Page>,
) -> Result<Json<ApiResponse<Vec<Value>>>, AppError> {
    let cursor = page
        .after
        .as_deref()
        .map(|id| normalize_identifier(id, "会话 ID", 128))
        .transpose()?;
    let mut tx = state.data_access.database().begin().await?;
    let items = sqlx::query_scalar("SELECT * FROM api.supervised_sessions($1, 25)")
        .bind(cursor)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(items)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Termination {
    reason: String,
    op_token: String,
}

async fn terminate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Termination>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    let id = normalize_identifier(&id, "会话 ID", 128)?;
    let reason = normalize_required_single_line(&input.reason, "终止原因", 200)?;
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &input.op_token,
            &format!("remote.session.terminate:{id}"),
        )
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.terminate_supervised_session($1, $2)")
        .bind(id)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(true)))
}

fn database_error(error: sqlx::Error) -> AppError {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("42501") => AppError::Forbidden("当前账号没有会话监督权限".into()),
        Some("P0002") => AppError::NotFound("未找到活动会话".into()),
        Some("22023") => AppError::BadRequest("监督参数无效".into()),
        _ => error.into(),
    }
}
