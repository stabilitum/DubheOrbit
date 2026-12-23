use crate::service::read_models;
use axum::Json;
use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::domain::iam::AuthorizedPrincipal;
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::op_token_scope::USAGE_ROLE_WRITE;
use crate::service::{audit::AuditService, auth::AuthService};
use crate::state::AppState;

type Response = Result<Json<ApiResponse<Value>>, AppError>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Filter {
    keyword: Option<String>,
    page: Option<u32>,
}

pub(super) async fn targets(
    State(state): State<AppState>,
    Query(filter): Query<Filter>,
) -> Response {
    let keyword = filter.keyword.unwrap_or_default();
    let page = filter.page.unwrap_or(1);
    if keyword.chars().count() > 128 || !(1..=100_000).contains(&page) {
        return Err(AppError::BadRequest("部门筛选条件无效".into()));
    }
    let params = serde_json::json!([keyword.trim(), page]);
    let source = async |tx: &mut sqlx::PgConnection| {
        let value = sqlx::query_scalar::<_, Value>(
        "WITH items AS (SELECT id,name,(SELECT d.parent_id FROM data.iam_user_groups d WHERE d.id=role_creation_targets.id) AS \"parentId\",can_grant_subtree AS \"canGrantSubtree\",can_grant_all AS \"canGrantAll\" FROM data.role_creation_targets WHERE strpos(lower(name),lower($1))>0 \
         ORDER BY name,id LIMIT 21 OFFSET $2) SELECT jsonb_build_object('list',coalesce((SELECT jsonb_agg(to_jsonb(s) ORDER BY s.name,s.id) \
         FROM (SELECT * FROM items ORDER BY name,id LIMIT 20) s),'[]'::jsonb),'more',(SELECT count(*)>20 FROM items),'canEnableAuditor',api.can_enable_tenant_auditor())",
    )
    .bind(keyword.trim())
    .bind(i64::from(page - 1) * 20)
    .fetch_one(&mut *tx)
    .await?;
        Ok(value)
    };
    let value = read_models::directory_query(&state, "role-options", &params, source).await?;
    Ok(Json(ApiResponse::ok(value)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NewRole {
    #[serde(default)]
    auditor: bool,
    scope: String,
    group_id: String,
    name: String,
    code: String,
    description: String,
    enabled: bool,
    op_token: String,
}

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(input): Json<NewRole>,
) -> Response {
    if actor.tenant_id.is_none() || actor.bootstrap_admin {
        return Err(AppError::Forbidden("需要租户身份".into()));
    }
    AuthService::new(state.clone())
        .consume_op_token(&headers, &input.op_token, USAGE_ROLE_WRITE)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let command = if input.auditor {
        sqlx::query_scalar("SELECT api.enable_tenant_auditor($1)").bind(&input.group_id)
    } else {
        sqlx::query_scalar("SELECT api.create_tenant_role($1,$2,$3,$4,$5,$6)")
            .bind(&input.group_id)
            .bind(input.name)
            .bind(input.code)
            .bind(input.description)
            .bind(input.enabled)
            .bind(&input.scope)
    };
    let id: String = command.fetch_one(&mut *tx).await.map_err(|error| {
        match error.as_database_error().and_then(|e| e.code()).as_deref() {
            Some("P0002") => AppError::NotFound("部门不存在或不可用".into()),
            Some("42501") => AppError::Forbidden("当前账号不能启用该系统角色".into()),
            Some("23505") => AppError::Conflict("当前租户已使用该角色编码".into()),
            Some("22023") => AppError::BadRequest("角色属性无效".into()),
            _ => error.into(),
        }
    })?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            &actor,
            "iam.role.create",
            "创建部门角色",
            &id,
            &json!({"groupId":input.group_id,"scope":input.scope}),
        )
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"id":id}))))
}
