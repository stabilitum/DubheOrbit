mod assignment;
mod code_requests;
mod customer_iam_change;
mod customer_package;
mod department_root;
mod followups;
mod iam_directory;
mod operator;
mod rename;
pub(crate) mod shadow;
mod transfer;
mod visit;

use axum::{
    Extension, Json, Router,
    extract::{Query, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    domain::iam::AuthorizedPrincipal, error::AppError, response::ApiResponse, state::AppState,
};

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Page {
    page: Option<u32>,
    page_size: Option<u32>,
    #[serde(default)]
    keyword: String,
    enabled: Option<bool>,
}

impl Page {
    fn bounds(&self) -> Result<(i64, i64), AppError> {
        let size = self.page_size.unwrap_or(20);
        let page = self.page.unwrap_or(1);
        if !(1..=100).contains(&size)
            || !(1..=1_000_000).contains(&page)
            || self.keyword.chars().count() > 128
            || self.keyword.chars().any(char::is_control)
        {
            return Err(AppError::BadRequest("分页或搜索参数无效".into()));
        }
        Ok((i64::from(size), i64::from(page - 1) * i64::from(size)))
    }
}

async fn operator_customers(State(state): State<AppState>, Query(page): Query<Page>) -> ResultPage {
    let (limit, offset) = page.bounds()?;
    let mut tx = state.data_access.database().begin().await?;
    let entries: Value = sqlx::query_scalar("SELECT api.operator_customer_directory($1,$2,$3,$4)")
        .bind(page.keyword)
        .bind(page.enabled)
        .bind(limit as i32)
        .bind(offset)
        .fetch_one(&mut *tx)
        .await
        .map_err(
            |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                Some("42501") => AppError::Forbidden("当前身份无权访问运营客户目录".into()),
                _ => tenant_change_error(error),
            },
        )?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(entries)))
}

pub fn customer_routes() -> Router<AppState> {
    Router::new()
        .route("/customers", get(operator_customers))
        .route(
            "/customers/{id}/devices",
            axum::routing::post(super::assets::import::customer),
        )
        .route(
            "/customers/{id}/package",
            get(customer_package::options).post(customer_package::change),
        )
        .route(
            "/customers/{id}/code-requests",
            axum::routing::post(code_requests::propose_customer),
        )
        .route(
            "/customers/{id}/transfer",
            axum::routing::post(transfer::change),
        )
        .route(
            "/customers/{id}/followups",
            get(followups::list).post(followups::add),
        )
        .route(
            "/code-requests",
            get(code_requests::list).post(code_requests::submit),
        )
        .route(
            "/code-requests/{id}/withdraw",
            axum::routing::post(code_requests::withdraw),
        )
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(super::cross_transfers::platform_routes())
        .route("/operators", axum::routing::post(operator::create))
        .route("/code-requests", get(code_requests::list))
        .route(
            "/code-requests/{id}/review",
            axum::routing::post(code_requests::review),
        )
        .route("/tenants/{id}/visit", axum::routing::post(visit::enter))
        .route("/tenants/{id}/shadow", axum::routing::post(shadow::enter))
        .route("/shadow", axum::routing::delete(shadow::exit))
        .route("/shadow/events", axum::routing::post(shadow::event))
        .route("/tenant-visit", get(visit::current))
        .route("/tenant-visit/{id}", axum::routing::delete(visit::exit))
        .route("/tenants", get(tenants).post(create))
        .route(
            "/tenants/{id}/assignment",
            get(assignment::read).post(assignment::change),
        )
        .route("/tenants/{id}/iam/{kind}", get(iam_directory::list))
        .route(
            "/tenants/{id}/iam/{kind}/{entry}",
            axum::routing::post(iam_directory::edit),
        )
        .route("/tenants/{id}/departments", get(department_root::directory))
        .route(
            "/tenants/{id}/departments/{department}/members",
            get(department_root::members),
        )
        .route(
            "/tenants/{id}/department-roots",
            axum::routing::post(department_root::create),
        )
        .route(
            "/tenants/{id}/departments/{department}/children",
            axum::routing::post(department_root::create_child),
        )
        .route(
            "/tenants/{id}/departments/{department}/properties",
            axum::routing::post(department_root::properties),
        )
        .route(
            "/tenants/{id}/departments/{department}/move",
            axum::routing::post(department_root::move_child),
        )
        .route(
            "/tenants/{id}/name",
            axum::routing::post(rename::change_name),
        )
        .route("/tenants/{id}/status", axum::routing::post(change_status))
        .route(
            "/tenants/{id}/code",
            axum::routing::post(rename::change_code),
        )
        .route("/tenants/{id}/package", axum::routing::post(change_package))
        .route("/packages", get(packages).post(create_package))
        .route("/packages/features", get(package_features))
        .route(
            "/packages/{id}",
            get(package_detail)
                .put(update_package)
                .delete(delete_package),
        )
}

fn tenant_change_error(error: sqlx::Error) -> AppError {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("P0001") => AppError::Conflict("租户设置已变更，请刷新后重试".into()),
        Some("23505") => AppError::Conflict("租户代码已使用或已保留".into()),
        Some("P0002") => AppError::NotFound("租户不存在".into()),
        Some("22023") => AppError::BadRequest("租户设置参数无效".into()),
        Some("42501") => AppError::Forbidden("需要平台管理员身份".into()),
        _ => AppError::from(error),
    }
}

async fn authorize_tenant_change(
    state: &AppState,
    actor: &AuthorizedPrincipal,
    headers: &axum::http::HeaderMap,
    session_epoch: &str,
    reason: &str,
    op_token: &str,
    scope: &str,
) -> Result<(i64, String), AppError> {
    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    authorize_change_input(state, headers, session_epoch, reason, op_token, scope).await
}

async fn authorize_change_input(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    session_epoch: &str,
    reason: &str,
    op_token: &str,
    scope: &str,
) -> Result<(i64, String), AppError> {
    let epoch = session_epoch
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| AppError::BadRequest("变更版本无效".into()))?;
    let reason =
        crate::security::input::normalize_required_single_line(reason, "变更原因", 256 * 4)?;
    if reason.chars().count() > 256 {
        return Err(AppError::BadRequest("变更原因最多 256 个字符".into()));
    }
    crate::service::auth::AuthService::new(state.clone())
        .consume_op_token(headers, op_token, scope)
        .await?;
    Ok((epoch, reason))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PackageChange {
    package_id: uuid::Uuid,
    session_epoch: String,
    reason: String,
    op_token: String,
}

async fn change_package(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    axum::extract::Path(code): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    Json(input): Json<PackageChange>,
) -> ResultPage {
    let (epoch, reason) = authorize_tenant_change(
        &state,
        &actor,
        &headers,
        &input.session_epoch,
        &input.reason,
        &input.op_token,
        crate::security::op_token_scope::PLATFORM_TENANT_PACKAGE,
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    let id = resolve_tenant(&mut tx, &code).await?;
    sqlx::query("SELECT api.set_tenant_package($1,$2,$3,$4)")
        .bind(id)
        .bind(input.package_id)
        .bind(epoch)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(tenant_change_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(
        serde_json::json!({ "packageId": input.package_id }),
    )))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StatusChange {
    enabled: bool,
    session_epoch: String,
    reason: String,
    op_token: String,
}

async fn change_status(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    axum::extract::Path(code): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    Json(input): Json<StatusChange>,
) -> ResultPage {
    let (epoch, reason) = authorize_tenant_change(
        &state,
        &actor,
        &headers,
        &input.session_epoch,
        &input.reason,
        &input.op_token,
        crate::security::op_token_scope::PLATFORM_TENANT_STATUS,
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    let id = resolve_tenant(&mut tx, &code).await?;
    sqlx::query("SELECT api.set_tenant_status($1,$2,$3,$4)")
        .bind(id)
        .bind(input.enabled)
        .bind(epoch)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(tenant_change_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(
        serde_json::json!({ "enabled": input.enabled }),
    )))
}

async fn resolve_tenant(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    code: &str,
) -> Result<uuid::Uuid, AppError> {
    if !crate::service::auth::valid_tenant_code(code) {
        return Err(AppError::BadRequest("租户代码无效".into()));
    }
    sqlx::query_scalar(
        r#"SELECT id FROM data.tenants WHERE lower(code COLLATE "C") = lower($1 COLLATE "C")"#,
    )
    .bind(code)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| AppError::NotFound("租户不存在".into()))
}

type ResultPage = Result<Json<ApiResponse<Value>>, AppError>;

async fn tenants(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Query(page): Query<Page>,
) -> ResultPage {
    list(&state, &actor, page, true).await
}

async fn packages(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Query(page): Query<Page>,
) -> ResultPage {
    list(&state, &actor, page, false).await
}

async fn list(
    state: &AppState,
    actor: &AuthorizedPrincipal,
    page: Page,
    tenants: bool,
) -> ResultPage {
    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    if !tenants && page.enabled.is_some() {
        return Err(AppError::BadRequest("套餐没有启停状态".into()));
    }
    let (limit, offset) = page.bounds()?;
    if page.keyword.trim().is_empty() && offset + limit <= 100 && page.enabled != Some(false) {
        use crate::service::read_models::Model;
        let model = match (tenants, page.enabled) {
            (false, _) => Model::Packages,
            (true, Some(true)) => Model::EnabledTenants,
            _ => Model::Tenants,
        };
        let mut result = model.read(state).await?;
        let rows = result["list"].as_array_mut().ok_or(AppError::Internal)?;
        rows.truncate((offset + limit) as usize);
        rows.drain(..rows.len().min(offset as usize));
        return Ok(Json(ApiResponse::ok(result)));
    }
    let statement = if tenants {
        include_str!("tenant_directory/tenants.sql")
    } else {
        include_str!("tenant_directory/packages.sql")
    };
    let mut query = sqlx::query_scalar(statement)
        .bind(page.keyword.trim())
        .bind(limit)
        .bind(offset);
    if tenants {
        query = query.bind(page.enabled);
    }
    let value: Value = query.fetch_one(state.data_access.database().pool()).await?;
    Ok(Json(ApiResponse::ok(value)))
}

async fn package_detail(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
) -> ResultPage {
    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    let value: Value = sqlx::query_scalar(include_str!("tenant_directory/package_detail.sql"))
        .bind(id)
        .fetch_optional(state.data_access.database().pool())
        .await?
        .ok_or_else(|| AppError::NotFound("套餐不存在".into()))?;
    Ok(Json(ApiResponse::ok(value)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NewTenant {
    code: String,
    name: String,
    package_id: uuid::Uuid,
    username: String,
    password: String,
    op_token: String,
}

async fn create(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    headers: axum::http::HeaderMap,
    Json(input): Json<NewTenant>,
) -> ResultPage {
    use crate::security::input::{normalize_required_single_line, validate_password_strength};
    use crate::service::credential_commit::{CredentialCommit, CredentialCreate};

    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    let name = normalize_required_single_line(&input.name, "租户名称", 128)?;
    let username = normalize_required_single_line(&input.username, "管理员账号", 128)?;
    validate_password_strength(&input.password)?;
    crate::service::auth::AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &input.op_token,
            crate::security::op_token_scope::PLATFORM_TENANT_CREATE,
        )
        .await?;
    let password = CredentialCommit::new(&state)
        .prepare_password(&username, &input.password, None)
        .await?;
    let mut tx = state.data_access.database().identity_write().await?;
    let principal_id: String =
        sqlx::query_scalar("SELECT principal_id FROM api.provision_tenant($1,$2,$3,$4)")
            .bind(&input.code)
            .bind(name)
            .bind(input.package_id)
            .bind(&username)
            .fetch_one(&mut *tx)
            .await
            .map_err(
                |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                    Some("23505") => AppError::Conflict("租户代码或管理员账号不可用".into()),
                    Some("22023") => AppError::BadRequest("租户参数或套餐无效".into()),
                    Some("42501") => AppError::Forbidden("需要平台管理员身份".into()),
                    _ => AppError::from(error),
                },
            )?;
    CredentialCommit::new(&state)
        .commit_create(
            tx,
            CredentialCreate {
                principal_id,
                password,
            },
        )
        .await?;
    Ok(Json(ApiResponse::ok(
        serde_json::json!({ "code": input.code }),
    )))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NewPackage {
    code: String,
    name: String,
    features: Vec<String>,
    op_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PackageEdit {
    revision: String,
    name: String,
    features: Vec<String>,
    reason: String,
    op_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PackageDelete {
    revision: String,
    reason: String,
    op_token: String,
}

async fn delete_package(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
    headers: axum::http::HeaderMap,
    Json(input): Json<PackageDelete>,
) -> ResultPage {
    let scope = format!(
        "{}{id}:{}",
        crate::security::op_token_scope::PLATFORM_PACKAGE_DELETE_PREFIX,
        input.revision
    );
    let (revision, reason) = authorize_tenant_change(
        &state,
        &actor,
        &headers,
        &input.revision,
        &input.reason,
        &input.op_token,
        &scope,
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.delete_tenant_package($1,$2,$3)")
        .bind(id)
        .bind(revision)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(
            |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                Some("23503") => AppError::Conflict("仍有租户使用该套餐".into()),
                Some("P0001") => AppError::Conflict("套餐已变更，请重新打开后删除".into()),
                Some("P0002") => AppError::NotFound("套餐不存在".into()),
                Some("42501") => AppError::Forbidden("无权删除此套餐".into()),
                Some("22023") => AppError::BadRequest("删除原因或版本无效".into()),
                _ => AppError::from(error),
            },
        )?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({ "id": id }))))
}

async fn update_package(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
    headers: axum::http::HeaderMap,
    Json(input): Json<PackageEdit>,
) -> ResultPage {
    let (revision, reason) = authorize_tenant_change(
        &state,
        &actor,
        &headers,
        &input.revision,
        &input.reason,
        &input.op_token,
        crate::security::op_token_scope::PLATFORM_PACKAGE_UPDATE,
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.update_tenant_package($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(revision)
        .bind(input.name)
        .bind(input.features)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(
            |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                Some("P0001") => AppError::Conflict("套餐已变更，请重新打开后编辑".into()),
                Some("P0002") => AppError::NotFound("套餐不存在".into()),
                Some("22023") => AppError::BadRequest("套餐名称、功能或变更原因无效".into()),
                Some("42501") => AppError::Forbidden("无权编辑此套餐".into()),
                _ => AppError::from(error),
            },
        )?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({ "id": id }))))
}

async fn package_features(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
) -> ResultPage {
    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    let features = crate::service::read_models::Model::Features
        .read(&state)
        .await?;
    Ok(Json(ApiResponse::ok(features)))
}

async fn create_package(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    headers: axum::http::HeaderMap,
    Json(input): Json<NewPackage>,
) -> ResultPage {
    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    let name =
        crate::security::input::normalize_required_single_line(&input.name, "套餐名称", 128)?;
    if input.features.len() > 256 || input.features.iter().any(|f| f.is_empty() || f.len() > 128) {
        return Err(AppError::BadRequest("套餐功能无效".into()));
    }
    crate::service::auth::AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &input.op_token,
            crate::security::op_token_scope::PLATFORM_PACKAGE_CREATE,
        )
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let id: uuid::Uuid = sqlx::query_scalar("SELECT api.create_tenant_package($1,$2,$3)")
        .bind(input.code)
        .bind(name)
        .bind(input.features)
        .fetch_one(&mut *tx)
        .await
        .map_err(
            |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                Some("23505") => AppError::Conflict("套餐代码已存在".into()),
                Some("22023") => AppError::BadRequest("套餐代码或功能无效".into()),
                Some("42501") => AppError::Forbidden("需要平台管理员身份".into()),
                _ => AppError::from(error),
            },
        )?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({ "id": id }))))
}
