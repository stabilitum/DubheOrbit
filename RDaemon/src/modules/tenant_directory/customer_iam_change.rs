use super::{
    ResultPage, authorize_tenant_change, iam_directory::Directory, resolve_tenant,
    tenant_change_error,
};
use crate::{
    domain::iam::AuthorizedPrincipal,
    error::AppError,
    response::ApiResponse,
    security::input::{
        normalize_identifier, normalize_optional_multiline, normalize_required_single_line,
        validate_password_strength,
    },
    service::{
        credential_commit::{
            CredentialAdvance, CredentialCommit, CredentialCreate, CredentialRevoke,
        },
        user_center::{validate_email, validate_phone},
    },
    state::AppState,
};
use axum::{Json, http::HeaderMap};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Command {
    session_epoch: String,
    reason: String,
    op_token: String,
    revision: Option<i64>,
    change: Change,
}

#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Change {
    CreateUser {
        #[serde(default)]
        role_ids: Vec<String>,
        #[serde(default)]
        default_scope: crate::domain::iam::MemberScope,
        code: String,
        name: String,
        group_id: String,
        email: Option<String>,
        phone: Option<String>,
        password: String,
        enabled: bool,
    },
    CreateRole {
        scope: String,
        code: String,
        name: String,
        group_id: String,
        description: String,
        enabled: bool,
    },
    UserProperties {
        name: String,
        email: Option<String>,
        phone: Option<String>,
    },
    ImportUser {
        name: String,
        email: Option<String>,
        phone: Option<String>,
        keys: Option<Vec<String>>,
    },
    RoleProperties {
        group_id: String,
        scope: String,
        name: String,
        description: String,
    },
    Status {
        enabled: bool,
    },
    Password {
        password: String,
    },
    Roles {
        keys: Vec<String>,
    },
    Features {
        keys: Vec<String>,
    },
    Delete,
}

struct Mutation {
    action: &'static str,
    fields: Value,
    password: Option<String>,
}

fn user_fields(name: &str, email: Option<&str>, phone: Option<&str>) -> Result<Value, AppError> {
    if name.trim().chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(AppError::BadRequest("昵称无效".into()));
    }
    Ok(json!({"name":name.trim(),"email":validate_email(email)?,"phone":validate_phone(phone)?}))
}

impl Change {
    fn mutation(self, kind: &Directory) -> Result<Mutation, AppError> {
        use Change::*;
        let (action, fields, password) = match (kind, self) {
            (
                Directory::Users,
                CreateUser {
                    role_ids,
                    default_scope,
                    code,
                    name,
                    group_id,
                    email,
                    phone,
                    password,
                    enabled,
                },
            ) => {
                validate_password_strength(&password)?;
                let mut fields = user_fields(&name, email.as_deref(), phone.as_deref())?;
                fields["code"] = json!(normalize_required_single_line(&code, "用户名", 128)?);
                fields["groupId"] = json!(normalize_identifier(&group_id, "部门", 64)?);
                if role_ids.len() > 64 {
                    return Err(AppError::BadRequest("角色数量超限".into()));
                }
                for role in &role_ids {
                    normalize_identifier(role, "角色标识", 64)?;
                }
                fields["keys"] = json!(role_ids);
                fields["defaultScope"] = json!(default_scope.as_str());
                fields["enabled"] = json!(enabled);
                ("create", fields, Some(password))
            }
            (
                Directory::Roles,
                CreateRole {
                    scope,
                    code,
                    name,
                    group_id,
                    description,
                    enabled,
                },
            ) => (
                "create",
                json!({
                "scope":scope,"code":normalize_identifier(&code,"角色编码",128)?,"name":normalize_required_single_line(&name,"角色名称",128)?,
                "groupId":normalize_identifier(&group_id,"部门",64)?,"description":normalize_optional_multiline(&description,"描述",1000)?,"enabled":enabled}),
                None,
            ),
            (Directory::Users, UserProperties { name, email, phone }) => (
                "properties",
                user_fields(&name, email.as_deref(), phone.as_deref())?,
                None,
            ),
            (
                Directory::Users,
                ImportUser {
                    name,
                    email,
                    phone,
                    keys,
                },
            ) => {
                let mut fields = user_fields(&name, email.as_deref(), phone.as_deref())?;
                if let Some(keys) = keys {
                    if keys.len() > 64 {
                        return Err(AppError::BadRequest("角色数量超限".into()));
                    }
                    for k in &keys {
                        normalize_identifier(k, "角色", 64)?;
                    }
                    fields["keys"] = json!(keys);
                }
                ("import", fields, None)
            }
            (
                Directory::Roles,
                RoleProperties {
                    name,
                    description,
                    group_id,
                    scope,
                },
            ) => (
                "properties",
                json!({"groupId":normalize_identifier(&group_id,"部门",64)?,"scope":scope,"name":normalize_required_single_line(&name,"角色名称",128)?,"description":normalize_optional_multiline(&description,"描述",1000)?}),
                None,
            ),
            (Directory::Users, Password { password }) => {
                validate_password_strength(&password)?;
                ("password", json!({}), Some(password))
            }
            (Directory::Users, Roles { keys }) if keys.len() <= 64 => {
                for k in &keys {
                    normalize_identifier(k, "角色", 64)?;
                }
                ("roles", json!({"keys":keys}), None)
            }
            (Directory::Roles, Features { keys }) if keys.len() <= 512 => {
                for k in &keys {
                    normalize_identifier(k, "功能", 128)?;
                }
                ("features", json!({"keys":keys}), None)
            }
            (Directory::Users | Directory::Roles, Status { enabled }) => {
                ("status", json!({"enabled":enabled}), None)
            }
            (Directory::Users | Directory::Roles, Delete) => ("delete", json!({}), None),
            _ => return Err(AppError::BadRequest("目录与操作不匹配".into())),
        };
        Ok(Mutation {
            action,
            fields,
            password,
        })
    }
}

#[derive(Deserialize)]
struct Subject {
    id: String,
    version: i64,
}
#[derive(Deserialize)]
struct ResultSet {
    id: String,
    affected: Vec<Subject>,
}

pub(super) async fn apply(
    state: AppState,
    actor: AuthorizedPrincipal,
    code: String,
    kind: Directory,
    id: String,
    headers: HeaderMap,
    input: Command,
) -> ResultPage {
    let id = normalize_identifier(&id, "对象标识", 64)?;
    let Mutation {
        action,
        fields,
        password,
    } = input.change.mutation(&kind)?;
    if (action == "create") != (id == "new") || (action == "create") != input.revision.is_none() {
        return Err(AppError::BadRequest("对象版本无效".into()));
    }
    let scope = format!(
        "platform.iam.edit:{}:{}:{}:{}",
        code.to_ascii_lowercase(),
        kind.key(),
        id,
        action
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
    let coordinator = CredentialCommit::new(&state);
    let prepared = match (action, password.as_deref()) {
        ("create", Some(raw)) => {
            let name = fields["code"].as_str().ok_or(AppError::Internal)?;
            let mut lookup = state.data_access.database().begin().await?;
            let tenant = resolve_tenant(&mut lookup, &code).await?;
            lookup.commit().await?;
            Some(
                coordinator
                    .prepare_scoped(name, raw, None, Some(tenant), None)
                    .await?,
            )
        }
        ("password", Some(raw)) => {
            let mut lookup = state.data_access.database().begin().await?;
            let tenant = resolve_tenant(&mut lookup, &code).await?;
            let (name, version): (String, i64) = sqlx::query_as(
                "SELECT username,authz_version FROM data.iam_users WHERE tenant_id=$1 AND id=$2
                    AND updated_at=$3 AND NOT bootstrap_admin",
            )
            .bind(tenant)
            .bind(&id)
            .bind(input.revision)
            .fetch_optional(&mut *lookup)
            .await?
            .ok_or_else(|| AppError::Conflict("账号已变更或不可管理".into()))?;
            lookup.commit().await?;
            Some(
                coordinator
                    .prepare_scoped(&name, raw, Some((&id, version)), Some(tenant), None)
                    .await?,
            )
        }
        _ => None,
    };
    let mut tx = state.data_access.database().identity_write().await?;
    let tenant = resolve_tenant(&mut tx, &code).await?;
    let command = if matches!(kind, Directory::Users) && action == "create" {
        sqlx::query_scalar::<_, sqlx::types::Json<ResultSet>>(
            "SELECT api.create_customer_iam_user($1,$2,$3,$4)",
        )
        .bind(tenant)
        .bind(epoch)
        .bind(&fields)
        .bind(&reason)
    } else if action == "import" {
        sqlx::query_scalar::<_, sqlx::types::Json<ResultSet>>(
            "SELECT api.import_customer_iam_user($1,$2,$3,$4,$5,$6)",
        )
        .bind(tenant)
        .bind(epoch)
        .bind(&id)
        .bind(input.revision)
        .bind(&fields)
        .bind(&reason)
    } else {
        sqlx::query_scalar::<_, sqlx::types::Json<ResultSet>>(
            "SELECT api.change_customer_iam($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(tenant)
        .bind(epoch)
        .bind(kind.key())
        .bind(&id)
        .bind(action)
        .bind(input.revision)
        .bind(&fields)
        .bind(&reason)
    };
    let sqlx::types::Json(result) = command.fetch_one(&mut *tx).await.map_err(|e| {
        match e.as_database_error().and_then(|db| db.code()).as_deref() {
            Some("23505") => AppError::Conflict("账号或角色编码已经使用".into()),
            Some("23503") => AppError::Conflict("对象仍被引用".into()),
            Some("P0002") => AppError::NotFound("客户、部门或对象不可用".into()),
            _ => tenant_change_error(e),
        }
    })?;
    if matches!(kind, Directory::Users) && action == "create" {
        coordinator
            .commit_create(
                tx,
                CredentialCreate {
                    principal_id: result.id.clone(),
                    password: prepared.ok_or(AppError::Internal)?,
                },
            )
            .await?;
    } else if action == "password" {
        coordinator
            .commit_password(tx, &id, prepared.ok_or(AppError::Internal)?)
            .await?;
    } else if action == "delete" && matches!(kind, Directory::Users) {
        coordinator
            .commit_revokes(
                tx,
                result
                    .affected
                    .into_iter()
                    .map(|u| CredentialRevoke {
                        principal_id: u.id,
                        current_version: u.version,
                    })
                    .collect(),
            )
            .await?;
    } else if result.affected.is_empty() {
        tx.commit().await?;
    } else {
        coordinator
            .commit_advances(
                tx,
                result
                    .affected
                    .into_iter()
                    .map(|u| CredentialAdvance {
                        principal_id: u.id,
                        current_version: u.version,
                    })
                    .collect(),
            )
            .await?;
    }
    Ok(Json(ApiResponse::ok(json!({"id":result.id}))))
}
