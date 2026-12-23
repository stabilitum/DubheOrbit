use super::{ResultPage, tenant_change_error};
use crate::{
    domain::iam::AuthorizedPrincipal,
    error::AppError,
    response::ApiResponse,
    security::{
        input::{normalize_identifier, normalize_required_single_line, validate_password_strength},
        op_token_scope::PLATFORM_OPERATOR_CREATE_PREFIX,
    },
    service::{
        auth::AuthService,
        credential_commit::{CredentialCommit, CredentialCreate},
    },
    state::AppState,
};
use axum::{Extension, Json, extract::State, http::HeaderMap};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NewOperator {
    department_id: String,
    username: String,
    password: String,
    data_scope: i32,
    #[serde(default)]
    followup: bool,
    #[serde(default)]
    transfer: bool,
    #[serde(default)]
    propose_code: bool,
    #[serde(default)]
    change_package: bool,
    #[serde(default)]
    create_device: bool,
    reason: String,
    op_token: String,
}

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(input): Json<NewOperator>,
) -> ResultPage {
    if !actor.bootstrap_admin || actor.tenant_id.is_some() {
        return Err(AppError::Forbidden("需要平台管理员身份".into()));
    }
    let department = normalize_identifier(&input.department_id, "部门", 64)?;
    let username = normalize_required_single_line(&input.username, "用户名", 128)?;
    let reason = normalize_required_single_line(&input.reason, "开通原因", 256)?;
    if !matches!(input.data_scope, 2 | 4)
        || ((input.propose_code || input.change_package) && !input.transfer)
        || (input.transfer && (input.data_scope != 2 || !input.followup))
    {
        return Err(AppError::BadRequest("运营名册范围无效".into()));
    }
    validate_password_strength(&input.password)?;
    let scope = format!(
        "{PLATFORM_OPERATOR_CREATE_PREFIX}{department}:{}{}{}",
        input.data_scope,
        match (
            input.change_package,
            input.propose_code,
            input.transfer,
            input.followup
        ) {
            (true, true, _, _) => ":proposal-package",
            (true, _, _, _) => ":package",
            (_, true, _, _) => ":proposal",
            (_, _, true, _) => ":transfer",
            (_, _, _, true) => ":followup",
            _ => "",
        },
        if input.create_device {
            ":device-create"
        } else {
            ""
        }
    );
    AuthService::new(state.clone())
        .consume_op_token(&headers, &input.op_token, &scope)
        .await?;
    let password = CredentialCommit::new(&state)
        .prepare_password(&username, &input.password, None)
        .await?;
    let mut tx = state.data_access.database().identity_write().await?;
    let query = if input.transfer {
        sqlx::query_scalar(if input.change_package && input.propose_code {
            "SELECT api.provision_proposal_supervisor($1,$2,$3,true)"
        } else if input.change_package {
            "SELECT api.provision_package_supervisor($1,$2,$3)"
        } else if input.propose_code {
            "SELECT api.provision_proposal_supervisor($1,$2,$3)"
        } else {
            "SELECT api.provision_transfer_supervisor($1,$2,$3)"
        })
        .bind(&department)
        .bind(&username)
        .bind(&reason)
    } else {
        sqlx::query_scalar("SELECT api.provision_customer_operator($1,$2,$3,$4,$5)")
            .bind(&department)
            .bind(&username)
            .bind(input.data_scope)
            .bind(&reason)
            .bind(input.followup)
    };
    let id: String = query.fetch_one(&mut *tx).await.map_err(|e| {
        match e.as_database_error().and_then(|db| db.code()).as_deref() {
            Some("23505") => AppError::Conflict("用户名或预设角色编码已使用".into()),
            Some("P0002") => AppError::NotFound("系统租户套餐或运营部门不可用".into()),
            _ => tenant_change_error(e),
        }
    })?;
    if input.create_device {
        sqlx::query("SELECT api.grant_device_proxy_role($1,$2,$3)")
            .bind(&id)
            .bind(&department)
            .bind(&reason)
            .execute(&mut *tx)
            .await
            .map_err(tenant_change_error)?;
    }
    CredentialCommit::new(&state)
        .commit_create(
            tx,
            CredentialCreate {
                principal_id: id.clone(),
                password,
            },
        )
        .await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({"id":id}))))
}
