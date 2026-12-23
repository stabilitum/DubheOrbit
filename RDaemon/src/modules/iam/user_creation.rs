use crate::service::read_models;
use axum::Json;
use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::domain::iam::AuthorizedPrincipal;
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::security::input::{
    normalize_identifier, normalize_required_single_line, validate_password_strength,
};
use crate::security::op_token_scope::USAGE_USER_WRITE;
use crate::service::credential_commit::{CredentialCommit, CredentialCreate};
use crate::service::user_center::{validate_email, validate_phone};
use crate::service::{audit::AuditService, auth::AuthService};
use crate::state::AppState;

type Response = Result<Json<ApiResponse<Value>>, AppError>;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Group,
    Role,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Filter {
    kind: Kind,
    group_id: Option<String>,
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
        return Err(AppError::BadRequest("筛选条件无效".into()));
    }
    let group = filter
        .group_id
        .map(|s| normalize_identifier(&s, "部门", 64))
        .transpose()?;
    let kind = match filter.kind {
        Kind::Group => "group",
        Kind::Role => "role",
    };
    let params = serde_json::json!([kind, group, keyword.trim(), page]);
    let source = async |tx: &mut sqlx::PgConnection| {
        let value = sqlx::query_scalar::<_, Value>(include_str!("user-creation-options.sql"))
            .bind(kind)
            .bind(&group)
            .bind(keyword.trim())
            .bind(i64::from(page - 1) * 40)
            .fetch_one(&mut *tx)
            .await?;
        Ok(value)
    };
    let value = read_models::directory_query(&state, "user-options", &params, source).await?;
    Ok(Json(ApiResponse::ok(value)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Create {
    username: String,
    #[serde(default)]
    nickname: String,
    password: String,
    email: String,
    phone: String,
    group_id: String,
    enabled: bool,
    role_ids: Vec<String>,
    op_token: String,
}

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(input): Json<Create>,
) -> Response {
    if actor.tenant_id.is_none() || actor.bootstrap_admin {
        return Err(AppError::Forbidden("需要租户身份".into()));
    }
    let username = normalize_required_single_line(&input.username, "用户名", 128)?;
    let group = normalize_identifier(&input.group_id, "部门", 64)?;
    if input.nickname.trim().chars().count() > 64 || input.nickname.chars().any(char::is_control) {
        return Err(AppError::BadRequest("昵称无效".into()));
    }
    validate_password_strength(&input.password)?;
    let email = validate_email((!input.email.is_empty()).then_some(input.email.as_str()))?;
    let phone = validate_phone((!input.phone.is_empty()).then_some(input.phone.as_str()))?;
    if input.role_ids.len() > 64 {
        return Err(AppError::BadRequest("选择数量超限".into()));
    }
    for id in &input.role_ids {
        normalize_identifier(id, "授权项", 64)?;
    }
    AuthService::new(state.clone())
        .consume_op_token(&headers, &input.op_token, USAGE_USER_WRITE)
        .await?;
    let password = CredentialCommit::new(&state)
        .prepare_password(&username, &input.password, None)
        .await?;
    let mut tx = state.data_access.database().identity_write().await?;
    let id: String =
        sqlx::query_scalar("SELECT api.create_named_department_user($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(&group)
            .bind(&username)
            .bind(email)
            .bind(phone)
            .bind(input.enabled)
            .bind(&input.role_ids)
            .bind(Vec::<String>::new())
            .bind(input.nickname.trim())
            .bind("SELF")
            .fetch_one(&mut *tx)
            .await
            .map_err(
                |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                    Some("23505") => AppError::Conflict("该用户名不可用".into()),
                    Some("P0002") => AppError::NotFound("部门、角色或资源不可分配".into()),
                    Some("22023") => AppError::BadRequest("用户属性无效".into()),
                    _ => error.into(),
                },
            )?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            &actor,
            "iam.user.created",
            "创建部门用户",
            &id,
            &json!({"groupId":group,"roleCount":input.role_ids.len()}),
        )
        .await?;
    CredentialCommit::new(&state)
        .commit_create(
            tx,
            CredentialCreate {
                principal_id: id.clone(),
                password,
            },
        )
        .await?;
    Ok(Json(ApiResponse::ok(json!({"id":id}))))
}
