use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::{error::AppError, response::ApiResponse, state::AppState};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(inbox).post(publish))
        .route("/delegations/{consent}", get(delegated_inbox))
        .route("/delegations/{consent}/{id}", get(delegated_detail))
        .route("/delegations/{consent}/{id}/read", post(delegated_receipt))
        .route("/recipients", get(recipients))
        .route("/{id}", get(read))
        .route("/{id}/read", post(mark_read))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Page {
    page: Option<u32>,
    page_size: Option<u32>,
    #[serde(default)]
    unread_only: bool,
}

impl Page {
    fn bounds(&self) -> Result<(i32, i64), AppError> {
        let size = self.page_size.unwrap_or(20);
        let page = self.page.unwrap_or(1);
        if !(1..=100).contains(&size) || !(1..=1000000).contains(&page) {
            return Err(AppError::BadRequest("公告分页参数无效".into()));
        }
        Ok((size as i32, i64::from(page - 1) * i64::from(size)))
    }
}

type Response = Result<Json<ApiResponse<Value>>, AppError>;

async fn inbox(State(state): State<AppState>, Query(page_query): Query<Page>) -> Response {
    let (limit, offset) = page_query.bounds()?;
    if limit == 1 && offset == 0 && page_query.unread_only {
        let value = crate::service::read_models::unread(&state).await?;
        return Ok(Json(ApiResponse::ok(value)));
    }
    let mut tx = state.data_access.database().begin().await?;
    let value = sqlx::query_scalar("SELECT api.notice_page($1,$2,$3)")
        .bind(limit)
        .bind(offset)
        .bind(page_query.unread_only)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(value)))
}

type Principal = axum::Extension<crate::domain::iam::AuthorizedPrincipal>;
async fn delegated_inbox(
    State(state): State<AppState>,
    actor: Principal,
    Path(consent): Path<Uuid>,
    Query(page): Query<Page>,
) -> Response {
    delegated(&state, &actor.0.session_id, consent, "list", None, page).await
}
async fn delegated_detail(
    State(state): State<AppState>,
    actor: Principal,
    Path((consent, id)): Path<(Uuid, Uuid)>,
) -> Response {
    delegated(
        &state,
        &actor.0.session_id,
        consent,
        "detail",
        Some(id),
        Page::default(),
    )
    .await
}
async fn delegated_receipt(
    State(state): State<AppState>,
    actor: Principal,
    Path((consent, id)): Path<(Uuid, Uuid)>,
) -> Response {
    delegated(
        &state,
        &actor.0.session_id,
        consent,
        "receipt",
        Some(id),
        Page::default(),
    )
    .await
}
async fn delegated(
    state: &AppState,
    parent: &str,
    consent: Uuid,
    action: &str,
    id: Option<Uuid>,
    page: Page,
) -> Response {
    let (limit, offset) = page.bounds()?;
    let mut tx = state.data_access.database().begin().await?;
    let value =
        sqlx::query_scalar::<_, Option<Value>>("SELECT api.consented_notice($1,$2,$3,$4,$5,$6,$7)")
            .bind(consent)
            .bind(parent)
            .bind(action)
            .bind(id)
            .bind(limit)
            .bind(offset)
            .bind(page.unread_only)
            .fetch_one(&mut *tx)
            .await
            .map_err(
                |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                    Some("42501") => AppError::Forbidden("当前登录没有有效的公告代办权限".into()),
                    _ => AppError::from(error),
                },
            )?
            .ok_or_else(|| AppError::NotFound("公告不存在或不可见".into()))?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(value)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipientSearch {
    audience: String,
    #[serde(default)]
    keyword: String,
}

async fn recipients(
    State(state): State<AppState>,
    Query(search): Query<RecipientSearch>,
) -> Response {
    if search.keyword.chars().count() > 128 || search.keyword.chars().any(char::is_control) {
        return Err(AppError::BadRequest("搜索文本无效".into()));
    }
    let source = match search.audience.as_str() {
        "user" => "SELECT id,username AS name FROM data.iam_users WHERE tenant_id=$1 AND status",
        "department" => {
            "SELECT id,name FROM data.iam_user_groups WHERE tenant_id=$1 AND status AND NOT hidden"
        }
        _ => return Err(AppError::BadRequest("受众类型无效".into())),
    };
    let realm = crate::security::audit_context::current()
        .and_then(|c| c.tenant_id)
        .ok_or_else(|| AppError::Forbidden("需要租户身份".into()))?;
    let mut tx = state.data_access.database().begin().await?;
    let sql = format!("SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY name,id),'[]'::jsonb) FROM
        (SELECT * FROM ({source}) visible WHERE strpos(lower(name),lower($2))>0 ORDER BY name,id LIMIT 30) r");
    let value = sqlx::query_scalar(&sql)
        .bind(realm)
        .bind(search.keyword.trim())
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(value)))
}

async fn mark_read(State(state): State<AppState>, Path(id): Path<Uuid>) -> Response {
    let mut tx = state.data_access.database().begin().await?;
    let visible: bool = sqlx::query_scalar("SELECT api.mark_notice_read($1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if !visible {
        return Err(AppError::NotFound("公告不存在或不可见".into()));
    }
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({ "read": true }))))
}

async fn read(State(state): State<AppState>, Path(id): Path<Uuid>) -> Response {
    let mut tx = state.data_access.database().begin().await?;
    let value = sqlx::query_scalar::<_, Option<Value>>("SELECT api.notice_detail($1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("公告不存在或不可见".into()))?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(value)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Notice {
    title: String,
    body: String,
    audience: String,
    target: Option<String>,
}

async fn publish(State(state): State<AppState>, Json(notice): Json<Notice>) -> Response {
    let valid_target = match notice.audience.as_str() {
        "all" => notice.target.is_none(),
        "user" | "department" => notice.target.as_deref().is_some_and(|id| {
            !id.trim().is_empty() && id.len() <= 64 && !id.chars().any(char::is_control)
        }),
        _ => false,
    };
    if !valid_target
        || !(1..=160).contains(&notice.title.trim().chars().count())
        || !(1..=16000).contains(&notice.body.trim().chars().count())
    {
        return Err(AppError::BadRequest("公告标题、正文或受众参数无效".into()));
    }
    let mut tx = state.data_access.database().begin().await?;
    let id: Option<Uuid> = sqlx::query_scalar("SELECT api.publish_tenant_notice($1,$2,$3,$4)")
        .bind(notice.title.trim())
        .bind(notice.body.trim())
        .bind(&notice.audience)
        .bind(&notice.target)
        .fetch_one(&mut *tx)
        .await?;
    let id = id.ok_or_else(|| AppError::Forbidden("无权向该受众发布公告".into()))?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({ "id": id }))))
}
