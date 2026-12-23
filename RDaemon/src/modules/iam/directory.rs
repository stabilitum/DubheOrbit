use crate::service::read_models;
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    error::AppError, response::ApiResponse, security::input::normalize_identifier, state::AppState,
};

type Response = Result<Json<ApiResponse<Value>>, AppError>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DirectoryPage {
    page: Option<u32>,
    page_size: Option<u32>,
    #[serde(default)]
    keyword: String,
    status: Option<bool>,
    group_id: Option<String>,
    role_id: Option<String>,
    candidates: Option<bool>,
}

pub(super) async fn list(
    State(state): State<AppState>,
    Query(query): Query<DirectoryPage>,
) -> Response {
    let size = query.page_size.unwrap_or(20);
    let page = query.page.unwrap_or(1);
    let group = query
        .group_id
        .as_deref()
        .map(|g| normalize_identifier(g, "部门标识", 64))
        .transpose()?;
    if !(1..=100).contains(&size)
        || !(1..=1_000_000).contains(&page)
        || query.keyword.chars().count() > 128
        || query.keyword.chars().any(char::is_control)
    {
        return Err(AppError::BadRequest("用户分页或搜索参数无效".into()));
    }
    if page == 1
        && size == 20
        && query.role_id.is_none()
        && group.is_none()
        && query.keyword.trim().is_empty()
        && query.status.is_none()
        && crate::service::read_models::tenant_cache_enabled(&state)
    {
        let value = crate::service::read_models::users(&state).await?;
        return Ok(Json(ApiResponse::ok(value)));
    }
    if let Some(role) = query.role_id {
        let mut tx = state.data_access.database().begin().await?;
        let id = normalize_identifier(&role, "角色标识", 64)?;
        let value = sqlx::query_scalar("SELECT api.role_member_directory(NULL,$1,$2,$3,$4,$5,$6)")
            .bind(id)
            .bind(query.candidates.unwrap_or(false))
            .bind(query.keyword.trim())
            .bind(group)
            .bind(i64::from(size))
            .bind(i64::from(page - 1) * i64::from(size))
            .fetch_one(&mut *tx)
            .await
            .map_err(
                |e| match e.as_database_error().and_then(|d| d.code()).as_deref() {
                    Some("P0002") => AppError::NotFound("角色不可见".into()),
                    _ => e.into(),
                },
            )?;
        tx.commit().await?;
        return Ok(Json(ApiResponse::ok(value)));
    }
    let request = read_models::UserRead::Page(
        query.keyword.trim(),
        query.status,
        group.as_deref(),
        i64::from(size),
        i64::from(page - 1) * i64::from(size),
    );
    let value = read_models::user_read(&state, request).await?;
    let value = read_models::with_contacts(&state, value).await?;
    Ok(Json(ApiResponse::ok(value)))
}

pub(super) async fn detail(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let id = normalize_identifier(&id, "用户标识", 64)?;
    let value = read_models::user_read(&state, read_models::UserRead::Detail(&id)).await?;
    if value.is_null() {
        return Err(AppError::NotFound("用户不存在或不可见".into()));
    }
    let value = read_models::with_contacts(&state, value).await?;
    Ok(Json(ApiResponse::ok(value)))
}
