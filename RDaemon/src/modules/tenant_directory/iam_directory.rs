use super::customer_iam_change::apply;
use super::{Page, ResultPage, authorize_tenant_change, resolve_tenant, tenant_change_error};
use crate::{
    domain::iam::AuthorizedPrincipal, error::AppError, response::ApiResponse, state::AppState,
};
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Directory {
    Users,
    Roles,
    Features,
}

impl Directory {
    pub(super) fn key(&self) -> &'static str {
        match self {
            Self::Users => "users",
            Self::Roles => "roles",
            Self::Features => "features",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct IamPage {
    page: Option<u32>,
    page_size: Option<u32>,
    #[serde(default)]
    keyword: String,
    enabled: Option<bool>,
    role_id: Option<String>,
    candidates: Option<bool>,
    group_id: Option<String>,
}

pub(super) async fn list(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path((code, kind)): Path<(String, Directory)>,
    Query(query): Query<IamPage>,
) -> ResultPage {
    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    let page = Page {
        page: query.page,
        page_size: query.page_size,
        keyword: query.keyword,
        enabled: query.enabled,
    };
    let (limit, offset) = page.bounds()?;
    let mut tx = state.data_access.database().begin().await?;
    let tenant = resolve_tenant(&mut tx, &code).await?;
    if let Some(role) = query.role_id {
        if !matches!(kind, Directory::Users) {
            return Err(AppError::BadRequest("成员目录类型无效".into()));
        }
        let role = crate::security::input::normalize_identifier(&role, "角色标识", 64)?;
        let group = query
            .group_id
            .as_deref()
            .map(|g| crate::security::input::normalize_identifier(g, "部门标识", 64))
            .transpose()?;
        let value = sqlx::query_scalar("SELECT api.role_member_directory($1,$2,$3,$4,$5,$6,$7)")
            .bind(tenant)
            .bind(role)
            .bind(query.candidates.unwrap_or(false))
            .bind(page.keyword.trim())
            .bind(group)
            .bind(limit)
            .bind(offset)
            .fetch_one(&mut *tx)
            .await
            .map_err(tenant_change_error)?;
        tx.commit().await?;
        return Ok(Json(ApiResponse::ok(value)));
    }
    let value = sqlx::query_scalar("SELECT api.platform_iam_directory($1,$2,$3,$4,$5,$6)")
        .bind(tenant)
        .bind(kind.key())
        .bind(page.keyword.trim())
        .bind(page.enabled)
        .bind(limit)
        .bind(offset)
        .fetch_one(&mut *tx)
        .await
        .map_err(tenant_change_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(value)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Edit {
    name: String,
    before: String,
    session_epoch: String,
    reason: String,
    op_token: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Request {
    Command(super::customer_iam_change::Command),
    Rename(Edit),
}

pub(super) async fn edit(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path((code, kind, id)): Path<(String, Directory, String)>,
    headers: HeaderMap,
    Json(request): Json<Request>,
) -> ResultPage {
    let input = match request {
        Request::Command(change) => {
            return apply(state, actor, code, kind, id, headers, change).await;
        }
        Request::Rename(input) => input,
    };
    let id = crate::security::input::normalize_identifier(&id, "对象标识", 64)?;
    let scope = format!(
        "platform.iam.edit:{}:{}:{}",
        code.to_ascii_lowercase(),
        kind.key(),
        id
    );
    let (epoch, reason) = authorize_tenant_change(
        &state,
        &actor,
        &headers,
        &input.session_epoch,
        &input.reason,
        &input.op_token,
        &scope,
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    let tenant = resolve_tenant(&mut tx, &code).await?;
    sqlx::query("SELECT api.edit_platform_iam_name($1,$2,$3,$4,$5,$6,$7)")
        .bind(tenant)
        .bind(epoch)
        .bind(kind.key())
        .bind(id)
        .bind(input.before)
        .bind(input.name.trim())
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(tenant_change_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!(true))))
}
