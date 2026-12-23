mod credentials;
pub(crate) mod machine;

use crate::{error::AppError, response::ApiResponse, state::AppState};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(credentials::issue))
        .route("/{id}/secret", axum::routing::patch(credentials::rotate))
        .route("/{id}/disable", axum::routing::post(credentials::disable))
        .route("/self", get(machine::own_identity))
        .route("/{id}", get(detail))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    page: u32,
    size: u32,
    #[serde(default)]
    description: String,
    status: Option<i32>,
    sort: Option<String>,
}
type Reply = Result<Json<ApiResponse<Value>>, AppError>;

async fn list(State(state): State<AppState>, Query(q): Query<Page>) -> Reply {
    if !(1..=1000000).contains(&q.page)
        || !(1..=100).contains(&q.size)
        || q.sort.as_deref().is_some_and(|sort| sort != "id,desc")
        || q.status.is_some_and(|s| !matches!(s, 1 | 2))
        || q.description.chars().count() > 200
        || q.description.chars().any(char::is_control)
    {
        return Err(AppError::BadRequest("应用筛选或分页参数无效".into()));
    }
    directory(
        &state,
        None,
        &q.description,
        q.status,
        q.size as i32,
        i64::from(q.page - 1) * i64::from(q.size),
    )
    .await
}
async fn detail(State(state): State<AppState>, Path(id): Path<Uuid>) -> Reply {
    directory(&state, Some(id), "", None, 1, 0).await
}
async fn directory(
    state: &AppState,
    id: Option<Uuid>,
    search: &str,
    status: Option<i32>,
    limit: i32,
    offset: i64,
) -> Reply {
    let mut tx = state.data_access.database().begin().await?;
    let result =
        sqlx::query_scalar::<_, Option<Value>>("SELECT CASE WHEN $1::uuid IS NULL THEN api.personal_app_directory(NULL,$2,$3,$4,$5) ELSE api.personal_app_detail($1) END")
            .bind(id)
            .bind(search)
            .bind(status)
            .bind(limit)
            .bind(offset)
            .fetch_one(&mut *tx)
            .await
            .map_err(
                |e| match e.as_database_error().and_then(|e| e.code()).as_deref() {
                    Some("42501") => AppError::Forbidden("没有个人应用读取权限".into()),
                    _ => AppError::from(e),
                },
            )?
            .ok_or_else(|| AppError::NotFound("应用不存在或不可见".into()))?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(result)))
}
