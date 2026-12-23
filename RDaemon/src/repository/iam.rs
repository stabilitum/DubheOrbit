use crate::domain::iam::{
    DepartmentRecord, FeatureApiLinkRecord, FeatureCatalogRecord, FeatureDependencyRecord,
    IamUserRecord, InvitationConsumeRecord, InvitationMutationRecord, InvitationRecord,
    PrincipalDirectory, RoleGroupRecord, RoleMutationRecord, RoleOptionRecord, RoleSummaryRecord,
    UserGroupMutationRecord, UserMutationRecord, UserRoleRefRecord, UserRowRecord,
};
use crate::domain::user_center::{AvatarObjectRow, UserCenterProfileRecord};
use crate::error::AppError;
use crate::infrastructure::database::DatabaseStore;
use sqlx::{Postgres, Transaction};

use super::lock::lock_resource;

#[derive(sqlx::FromRow)]
pub(crate) struct ActivePrincipal {
    #[sqlx(flatten)]
    pub user: IamUserRecord,
    pub tenant_id: Option<uuid::Uuid>,
}

pub struct RoleWriteValues<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub code: &'a str,
    pub description: &'a str,
    pub group_id: &'a str,
    pub status: bool,
    pub now_epoch_millis: i64,
}

pub struct UserGroupWriteValues<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub code: &'a str,
    pub parent_id: Option<&'a str>,
    pub path: &'a str,
    pub depth: i32,
    pub sort_order: i32,
    pub status: bool,
    pub remark: Option<&'a str>,
    pub now_epoch_millis: i64,
}

pub struct InvitationWriteValues<'a> {
    pub default_scope: &'a str,
    pub id: &'a str,
    pub code_hash: &'a str,
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub target_group_id: &'a str,
    pub status: &'a str,
    pub usage_limit: i32,
    pub expires_at: Option<i64>,
    pub created_by_user_id: &'a str,
    pub created_by_group_id: &'a str,
    pub now_epoch_millis: i64,
}

pub struct UserWriteValues<'a> {
    pub id: &'a str,
    pub username: &'a str,
    pub invitation_code_id: Option<&'a str>,
    pub now_epoch_millis: i64,
}

/// Admin-created user row values. Unlike self-registration (`UserWriteValues`), an admin sets the
/// initial status and optional email/phone, and never carries an invitation code id.
pub struct AdminUserWriteValues<'a> {
    pub id: &'a str,
    pub username: &'a str,
    pub email: Option<&'a str>,
    pub phone: Option<&'a str>,
    pub status: bool,
    pub now_epoch_millis: i64,
}

/// Admin user profile update values (identity fields only; password is updated separately).
pub struct AdminUserUpdateValues<'a> {
    pub id: &'a str,
    pub username: &'a str,
    pub email: Option<&'a str>,
    pub phone: Option<&'a str>,
    pub status: bool,
    pub now_epoch_millis: i64,
}

#[derive(Clone)]
pub struct IamRepository {
    database: DatabaseStore,
}

impl IamRepository {
    pub fn new(database: DatabaseStore) -> Self {
        Self { database }
    }

    pub async fn begin(&self) -> Result<Transaction<'_, Postgres>, AppError> {
        self.database.begin().await
    }

    pub async fn find_role_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        role_id: &str,
    ) -> Result<Option<RoleMutationRecord>, AppError> {
        lock_resource(transaction, "iam:role", role_id).await?;
        Ok(sqlx::query_as::<_, RoleMutationRecord>(
            r#"
SELECT id, system_builtin, editable, deletable, assignable
FROM iam_roles
WHERE id = $1
"#,
        )
        .bind(role_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    pub async fn find_role_group_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        group_id: &str,
    ) -> Result<Option<RoleGroupRecord>, AppError> {
        lock_resource(transaction, "iam:user-group", group_id).await?;
        Ok(sqlx::query_as::<_, RoleGroupRecord>(
            r#"
SELECT id, name, allow_member_bind
FROM iam_user_groups
WHERE id = $1
"#,
        )
        .bind(group_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    pub async fn role_code_owner_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        role_code: &str,
    ) -> Result<Option<String>, AppError> {
        lock_resource(transaction, "iam:role-code", role_code).await?;
        Ok(sqlx::query_scalar::<_, String>(
            r#"
SELECT id
FROM iam_roles
WHERE code = $1
LIMIT 1
"#,
        )
        .bind(role_code)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    pub async fn create_role(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &RoleWriteValues<'_>,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_iam_role($1, $2, $3, $4, $5, $6, $7)")
            .bind(values.id)
            .bind(values.name)
            .bind(values.code)
            .bind(values.description)
            .bind(values.group_id)
            .bind(values.status)
            .bind(values.now_epoch_millis)
            .execute(&mut **transaction)
            .await
            .map_err(map_role_write_error)?;
        Ok(())
    }

    pub async fn update_role(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &RoleWriteValues<'_>,
    ) -> Result<(), AppError> {
        let updated =
            sqlx::query_scalar::<_, bool>("SELECT api.update_iam_role($1, $2, $3, $4, $5, $6, $7)")
                .bind(values.id)
                .bind(values.name)
                .bind(values.code)
                .bind(values.description)
                .bind(values.group_id)
                .bind(values.status)
                .bind(values.now_epoch_millis)
                .fetch_one(&mut **transaction)
                .await
                .map_err(map_role_write_error)?;
        if !updated {
            return Err(AppError::NotFound("role does not exist".to_string()));
        }
        Ok(())
    }

    pub async fn replace_role_feature_grants(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        role_id: &str,
        feature_codes: &[String],
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.replace_iam_role_feature_grants($1, $2, $3)")
            .bind(role_id)
            .bind(feature_codes)
            .bind(now_epoch_millis)
            .execute(&mut **transaction)
            .await?;
        Ok(())
    }

    pub async fn replace_role_api_overrides(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        role_id: &str,
        allow_codes: &[String],
        deny_codes: &[String],
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.replace_iam_role_api_overrides($1, $2, $3, $4)")
            .bind(role_id)
            .bind(allow_codes)
            .bind(deny_codes)
            .bind(now_epoch_millis)
            .execute(&mut **transaction)
            .await?;
        Ok(())
    }

    pub async fn replace_role_effective_api_grants(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        role_id: &str,
        api_codes: &[String],
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.replace_iam_role_effective_api_grants($1, $2, $3)")
            .bind(role_id)
            .bind(api_codes)
            .bind(now_epoch_millis)
            .execute(&mut **transaction)
            .await?;
        Ok(())
    }

    /// 仅返回实际推进的主体和原版本，供同一事务撤销旧会话。
    pub async fn advance_role_members(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        role_id: &str,
        now_epoch_millis: i64,
    ) -> Result<Vec<(String, i64)>, AppError> {
        Ok(sqlx::query_as(
            "SELECT principal_id, previous_version FROM api.advance_role_members($1,$2)",
        )
        .bind(role_id)
        .bind(now_epoch_millis)
        .fetch_all(&mut **transaction)
        .await?)
    }

    pub async fn delete_role(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        role_id: &str,
    ) -> Result<String, AppError> {
        lock_resource(transaction, "iam:role", role_id).await?;
        let missing = || AppError::NotFound("角色不存在或不可删除".into());
        let code = sqlx::query_scalar::<_, String>(
            "SELECT code FROM data.visible_role_directory WHERE id=$1 AND deletable",
        )
        .bind(role_id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(missing)?;
        let deleted = sqlx::query_scalar::<_, bool>("SELECT api.delete_iam_role($1)")
            .bind(role_id)
            .fetch_one(&mut **transaction)
            .await
            .map_err(|error| {
                if error
                    .as_database_error()
                    .is_some_and(|e| e.is_foreign_key_violation())
                {
                    AppError::Conflict("角色仍被用户或邀请码引用".into())
                } else {
                    error.into()
                }
            })?;
        if !deleted {
            return Err(missing());
        }
        Ok(code)
    }

    pub async fn find_user_group_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        group_id: &str,
    ) -> Result<Option<UserGroupMutationRecord>, AppError> {
        lock_resource(transaction, "iam:user-group", group_id).await?;
        Ok(sqlx::query_as::<_, UserGroupMutationRecord>(
            r#"
SELECT id, code, path, depth, system_builtin, editable
FROM iam_user_groups
WHERE id = $1
"#,
        )
        .bind(group_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// Reads a department projection on the caller's transaction connection so a successful
    /// department write never returns a false 500 because the post-commit connection read failed.
    pub async fn find_department_in_transaction(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        group_id: &str,
    ) -> Result<Option<DepartmentRecord>, AppError> {
        Ok(sqlx::query_as::<_, DepartmentRecord>(
            r#"
SELECT
  g.id,
  g.name,
  g.code,
  g.parent_id,
  parent.name AS parent_name,
  g.path,
  g.depth,
  g.sort_order,
  g.status,
  g.remark,
  g.system_builtin,
  g.editable,
  g.deletable,
  COALESCE(member_counts.member_count, 0) AS member_count,
  COALESCE(role_counts.role_count, 0) AS role_count
FROM iam_user_groups g
LEFT JOIN iam_user_groups parent ON parent.id = g.parent_id
LEFT JOIN (
  SELECT group_id, COUNT(*) AS member_count
  FROM iam_user_group_members
  GROUP BY group_id
) member_counts ON member_counts.group_id = g.id
LEFT JOIN (
  SELECT group_id, COUNT(*) AS role_count
  FROM iam_roles
  GROUP BY group_id
) role_counts ON role_counts.group_id = g.id
WHERE g.id = $1 AND g.hidden = FALSE
"#,
        )
        .bind(group_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    pub async fn user_group_code_owner_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        code: &str,
    ) -> Result<Option<String>, AppError> {
        lock_resource(transaction, "iam:user-group-code", code).await?;
        Ok(sqlx::query_scalar::<_, String>(
            r#"
SELECT id
FROM iam_user_groups
WHERE code = $1
LIMIT 1
"#,
        )
        .bind(code)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    pub async fn create_user_group(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &UserGroupWriteValues<'_>,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_iam_user_group($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)")
            .bind(values.id)
            .bind(values.name)
            .bind(values.code)
            .bind(values.parent_id)
            .bind(values.path)
            .bind(values.depth)
            .bind(values.sort_order)
            .bind(values.status)
            .bind(values.remark)
            .bind(values.now_epoch_millis)
            .execute(&mut **transaction)
            .await
            .map_err(map_user_group_write_error)?;
        Ok(())
    }

    pub async fn update_user_group(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &UserGroupWriteValues<'_>,
    ) -> Result<(), AppError> {
        let updated = sqlx::query_scalar::<_, bool>(
            "SELECT api.update_iam_user_group($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(values.id)
        .bind(values.name)
        .bind(values.code)
        .bind(values.parent_id)
        .bind(values.path)
        .bind(values.depth)
        .bind(values.sort_order)
        .bind(values.status)
        .bind(values.remark)
        .bind(values.now_epoch_millis)
        .fetch_one(&mut **transaction)
        .await
        .map_err(map_user_group_write_error)?;
        if !updated {
            return Err(AppError::NotFound("user group does not exist".to_string()));
        }
        Ok(())
    }

    pub async fn delete_user_group(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        group_id: &str,
    ) -> Result<(), AppError> {
        let deleted = sqlx::query_scalar::<_, bool>("SELECT api.delete_iam_user_group($1)")
            .bind(group_id)
            .fetch_one(&mut **transaction)
            .await
            .map_err(|error| {
                if let sqlx::Error::Database(db) = &error
                    && db.is_foreign_key_violation()
                {
                    AppError::Conflict("部门仍被使用，无法删除".into())
                } else {
                    error.into()
                }
            })?;
        if !deleted {
            return Err(AppError::NotFound("user group does not exist".to_string()));
        }
        Ok(())
    }

    /// Locks a user group row for existence/allow-member-bind checks during invitation create.
    pub async fn find_group_binding_target_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        group_id: &str,
    ) -> Result<Option<RoleGroupRecord>, AppError> {
        self.find_role_group_for_update(transaction, group_id).await
    }

    pub async fn create_invitation(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &InvitationWriteValues<'_>,
    ) -> Result<(), AppError> {
        sqlx::query(
            "SELECT api.create_iam_invitation($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(values.id)
        .bind(values.code_hash)
        .bind(values.name)
        .bind(values.description)
        .bind(values.target_group_id)
        .bind(values.status)
        .bind(values.usage_limit)
        .bind(values.expires_at)
        .bind(values.created_by_user_id)
        .bind(values.created_by_group_id)
        .bind(values.now_epoch_millis)
        .bind(values.default_scope)
        .execute(&mut **transaction)
        .await
        .map_err(map_invitation_write_error)?;
        Ok(())
    }

    pub async fn create_invitation_role(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        invitation_code_id: &str,
        role_id: &str,
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_iam_invitation_role($1, $2, $3)")
            .bind(invitation_code_id)
            .bind(role_id)
            .bind(now_epoch_millis)
            .execute(&mut **transaction)
            .await
            .map_err(map_invitation_write_error)?;
        Ok(())
    }

    /// Reads a single invitation row projection inside a transaction (post-create response).
    pub async fn find_invitation_in_transaction(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        invitation_id: &str,
    ) -> Result<Option<InvitationRecord>, AppError> {
        Ok(sqlx::query_as::<_, InvitationRecord>(
            r#"
SELECT
  i.id,
  i.name,
  i.description,
  i.target_group_id,
  i.default_scope::text AS default_scope,
  g.name AS target_group_name,
  i.status,
  i.usage_limit,
  i.usage_count,
  i.expires_at,
  i.created_at,
  i.created_by_user_id,
  u.username AS created_by_username,
  string_agg(r.name, ',' ORDER BY r.name) AS role_names_csv
FROM iam_invitation_codes i
LEFT JOIN iam_user_groups g ON g.id = i.target_group_id
LEFT JOIN iam_users u ON u.id = i.created_by_user_id
LEFT JOIN iam_invitation_code_roles ir ON ir.invitation_code_id = i.id
LEFT JOIN iam_roles r ON r.id = ir.role_id
WHERE i.id = $1
GROUP BY
  i.id, i.name, i.description, i.target_group_id, g.name, i.status,
  i.usage_limit, i.usage_count, i.expires_at, i.created_at,
  i.created_by_user_id, u.username
"#,
        )
        .bind(invitation_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// Locks an invitation code by its HMAC hash for the registration consume path.
    pub async fn find_invitation_by_code_hash_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        code_hash: &str,
    ) -> Result<Option<InvitationConsumeRecord>, AppError> {
        lock_resource(transaction, "iam:invitation-code", code_hash).await?;
        Ok(sqlx::query_as::<_, InvitationConsumeRecord>(
            r#"
SELECT * FROM api.lock_registration_invitation($1)
"#,
        )
        .bind(code_hash)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// Returns the assignable role ids bound to an invitation code.
    pub async fn list_invitation_role_ids(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        invitation_code_id: &str,
    ) -> Result<Vec<String>, AppError> {
        Ok(sqlx::query_scalar::<_, String>(
            r#"
SELECT ir.role_id
FROM iam_invitation_code_roles ir
INNER JOIN iam_roles r ON r.id = ir.role_id
WHERE ir.invitation_code_id = $1 AND r.status = TRUE AND r.assignable = TRUE
"#,
        )
        .bind(invitation_code_id)
        .fetch_all(&mut **transaction)
        .await?)
    }

    /// Increments an invitation's usage count by one within the consume transaction.
    pub async fn increment_invitation_usage(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        invitation_id: &str,
    ) -> Result<(), AppError> {
        let updated =
            sqlx::query_scalar::<_, bool>("SELECT api.increment_iam_invitation_usage($1)")
                .bind(invitation_id)
                .fetch_one(&mut **transaction)
                .await?;
        if !updated {
            return Err(AppError::NotFound(
                "invitation code does not exist".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn create_user(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &UserWriteValues<'_>,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_iam_user($1, $2, $3, $4)")
            .bind(values.id)
            .bind(values.username)
            .bind(values.invitation_code_id)
            .bind(values.now_epoch_millis)
            .execute(&mut **transaction)
            .await
            .map_err(map_user_write_error)?;
        Ok(())
    }

    pub async fn create_user_group_member(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        group_id: &str,
        primary_group: bool,
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_iam_user_group_member($1, $2, $3, $4)")
            .bind(user_id)
            .bind(group_id)
            .bind(primary_group)
            .bind(now_epoch_millis)
            .execute(&mut **transaction)
            .await
            .map_err(map_user_write_error)?;
        Ok(())
    }

    pub async fn create_user_role_binding(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        role_id: &str,
        group_id: &str,
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_iam_user_role_binding($1, $2, $3, $4)")
            .bind(user_id)
            .bind(role_id)
            .bind(group_id)
            .bind(now_epoch_millis)
            .execute(&mut **transaction)
            .await
            .map_err(map_user_write_error)?;
        Ok(())
    }

    /// Locks a user row for admin write/status/delete guards.
    pub async fn find_user_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
    ) -> Result<Option<UserMutationRecord>, AppError> {
        lock_resource(transaction, "iam:user", user_id).await?;
        Ok(sqlx::query_as::<_, UserMutationRecord>(
            r#"
SELECT id, username, status, bootstrap_admin, authz_version
FROM iam_users
WHERE id = $1
"#,
        )
        .bind(user_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// 限定全部任职部门均可管理的用户；与凭据变更共用账号锁。
    pub async fn find_department_user_target(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        api_code: &str,
    ) -> Result<Option<UserMutationRecord>, AppError> {
        lock_resource(transaction, "iam:user", user_id).await?;
        Ok(sqlx::query_as::<_, UserMutationRecord>(
            r#"SELECT u.id,u.username,u.status,u.bootstrap_admin,u.authz_version
               FROM data.iam_users u JOIN data.editable_department_users d
                 ON (d.tenant_id,d.id)=(u.tenant_id,u.id)
               WHERE u.id=$1 AND d.api_code=$2"#,
        )
        .bind(user_id)
        .bind(api_code)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// Inserts an admin-created user (status set by caller, no invitation code).
    pub async fn create_user_admin(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &AdminUserWriteValues<'_>,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_iam_admin_user($1, $2, $3, $4, $5, $6)")
            .bind(values.id)
            .bind(values.username)
            .bind(values.email)
            .bind(values.phone)
            .bind(values.status)
            .bind(values.now_epoch_millis)
            .execute(&mut **transaction)
            .await
            .map_err(map_user_write_error)?;
        Ok(())
    }

    /// Updates an admin-managed user's identity fields and bumps `authz_version` so existing
    /// sessions are invalidated on the next authenticated request (status/role changes take effect
    /// immediately).
    pub async fn update_user_admin(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        values: &AdminUserUpdateValues<'_>,
    ) -> Result<(), AppError> {
        let updated = sqlx::query_scalar::<_, bool>(
            "SELECT api.update_iam_admin_user($1, $2, $3, $4, $5, $6)",
        )
        .bind(values.id)
        .bind(values.username)
        .bind(values.email)
        .bind(values.phone)
        .bind(values.status)
        .bind(values.now_epoch_millis)
        .fetch_one(&mut **transaction)
        .await
        .map_err(map_user_write_error)?;
        if !updated {
            return Err(AppError::NotFound("user does not exist".to_string()));
        }
        Ok(())
    }

    /// Updates only a user's username (bootstrap-admin edit path) and bumps `authz_version`.
    pub async fn update_user_username(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        username: &str,
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        let updated = sqlx::query_scalar::<_, bool>("SELECT api.update_iam_username($1, $2, $3)")
            .bind(user_id)
            .bind(username)
            .bind(now_epoch_millis)
            .fetch_one(&mut **transaction)
            .await
            .map_err(map_user_write_error)?;
        if !updated {
            return Err(AppError::NotFound("user does not exist".to_string()));
        }
        Ok(())
    }

    /// Sets a user's enabled flag and bumps `authz_version` to invalidate live sessions.
    pub async fn set_user_status(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        status: bool,
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        let updated = sqlx::query_scalar::<_, bool>("SELECT api.set_iam_user_status($1, $2, $3)")
            .bind(user_id)
            .bind(status)
            .bind(now_epoch_millis)
            .fetch_one(&mut **transaction)
            .await?;
        if !updated {
            return Err(AppError::NotFound("user does not exist".to_string()));
        }
        Ok(())
    }

    /// 只推进 `authz_version`；密码材料仅由 `device_manage` 保存。
    pub async fn touch_user_authz(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        let updated = sqlx::query_scalar::<_, bool>("SELECT api.touch_iam_user_authz($1, $2)")
            .bind(user_id)
            .bind(now_epoch_millis)
            .fetch_one(&mut **transaction)
            .await?;
        if !updated {
            return Err(AppError::NotFound("user does not exist".to_string()));
        }
        Ok(())
    }

    /// Replaces a user's primary group membership with a single new primary group.
    pub async fn replace_user_primary_group(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        group_id: Option<&str>,
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.replace_iam_user_primary_group($1, $2, $3)")
            .bind(user_id)
            .bind(group_id)
            .bind(now_epoch_millis)
            .execute(&mut **transaction)
            .await
            .map_err(map_user_write_error)?;
        Ok(())
    }

    /// Replaces all of a user's role bindings within the given group.
    pub async fn replace_user_role_bindings(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        role_ids: &[String],
        group_id: &str,
        now_epoch_millis: i64,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.replace_iam_user_role_bindings($1, $2, $3, $4)")
            .bind(user_id)
            .bind(role_ids)
            .bind(group_id)
            .bind(now_epoch_millis)
            .execute(&mut **transaction)
            .await
            .map_err(map_user_write_error)?;
        Ok(())
    }

    /// Replaces all of a user's resource grants.
    pub async fn replace_user_resources(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        resource_ids: &[String],
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.replace_iam_user_resources($1, $2)")
            .bind(user_id)
            .bind(resource_ids)
            .execute(&mut **transaction)
            .await
            .map_err(map_user_write_error)?;
        Ok(())
    }

    /// Deletes a user and all dependent rows (memberships, role bindings, resources, sessions).
    pub async fn delete_user(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
    ) -> Result<(), AppError> {
        let deleted = sqlx::query_scalar::<_, bool>("SELECT api.delete_iam_user($1)")
            .bind(user_id)
            .fetch_one(&mut **transaction)
            .await?;
        if !deleted {
            return Err(AppError::NotFound("user does not exist".to_string()));
        }
        Ok(())
    }

    /// Locks an invitation code for admin status/delete guards.
    pub async fn find_invitation_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        invitation_id: &str,
    ) -> Result<Option<InvitationMutationRecord>, AppError> {
        lock_resource(transaction, "iam:invitation", invitation_id).await?;
        Ok(sqlx::query_as::<_, InvitationMutationRecord>(
            r#"
SELECT id, status, usage_count
FROM iam_invitation_codes
WHERE id = $1 AND tenant_id=data.session_tenant() AND created_by_user_id=current_setting('adms.actor_id',true)
"#,
        )
        .bind(invitation_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// Updates an invitation code's lifecycle status.
    pub async fn set_invitation_status(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        invitation_id: &str,
        status: &str,
    ) -> Result<(), AppError> {
        let updated = sqlx::query_scalar::<_, bool>("SELECT api.set_iam_invitation_status($1, $2)")
            .bind(invitation_id)
            .bind(status)
            .fetch_one(&mut **transaction)
            .await?;
        if !updated {
            return Err(AppError::NotFound(
                "invitation code does not exist".to_string(),
            ));
        }
        Ok(())
    }

    /// Deletes an invitation code and its role bindings.
    pub async fn delete_invitation(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        invitation_id: &str,
    ) -> Result<(), AppError> {
        let deleted = sqlx::query_scalar::<_, bool>("SELECT api.delete_iam_invitation($1)")
            .bind(invitation_id)
            .fetch_one(&mut **transaction)
            .await?;
        if !deleted {
            return Err(AppError::NotFound(
                "invitation code does not exist".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn list_role_authorization_catalog_in_transaction(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
    ) -> Result<
        (
            Vec<FeatureCatalogRecord>,
            Vec<FeatureDependencyRecord>,
            Vec<FeatureApiLinkRecord>,
        ),
        AppError,
    > {
        let features = sqlx::query_as::<_, FeatureCatalogRecord>(
            r#"
SELECT feature_key, parent_key, sort_order
FROM iam_feature_catalog
ORDER BY module_code, sort_order, feature_key
"#,
        )
        .fetch_all(&mut **transaction)
        .await?;
        let dependencies = sqlx::query_as::<_, FeatureDependencyRecord>(
            r#"
SELECT feature_key, depends_on_key
FROM iam_feature_dependencies
ORDER BY feature_key, depends_on_key
"#,
        )
        .fetch_all(&mut **transaction)
        .await?;
        let api_links = sqlx::query_as::<_, FeatureApiLinkRecord>(
            r#"
SELECT feature_key, api_code
FROM iam_feature_api_links
ORDER BY feature_key, api_code
"#,
        )
        .fetch_all(&mut **transaction)
        .await?;
        Ok((features, dependencies, api_links))
    }

    /// 在同一个带租户和审计上下文的快照内读取当前账号的展示信息。
    pub(crate) async fn principal_directory(
        &self,
        principal: &str,
        version: i64,
    ) -> Result<PrincipalDirectory, AppError> {
        let mut tx = self.begin().await?;
        let result = sqlx::query_as(include_str!("principal-directory.sql"))
            .bind(principal)
            .bind(version)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(AppError::Unauthorized)?;
        tx.commit().await?;
        Ok(result)
    }

    /// 租户代码仅用于登录定位。后续会话完全根据已验证的主体 ID 恢复归属。
    pub(crate) async fn login_tenant(
        &self,
        tenant_code: &str,
    ) -> Result<Option<(uuid::Uuid, i64)>, AppError> {
        Ok(sqlx::query_as(
            r#"SELECT id,session_epoch FROM data.tenants
               WHERE enabled AND lower(code COLLATE "C")=lower($1::text COLLATE "C")"#,
        )
        .bind(tenant_code)
        .fetch_optional(self.database.pool())
        .await?)
    }

    /// 包含停用的租户，使其到期绑定也能被撤销。游标走到末尾后由调度器回绕。
    pub async fn timer_tenants(
        &self,
        after: Option<uuid::Uuid>,
    ) -> Result<Vec<uuid::Uuid>, AppError> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM data.tenants WHERE $1::uuid IS NULL OR id>$1 ORDER BY id LIMIT 16",
        )
        .bind(after)
        .fetch_all(self.database.pool())
        .await?)
    }

    /// 使用保存绑定的身份在单条查询中复核租户、角色和套餐；时间戳来自同一次授权查询。
    pub async fn timer_permission(
        &self,
        tenant: uuid::Uuid,
        actor: &str,
    ) -> Result<(bool, i64), AppError> {
        let mut tx = self.database.begin_scoped(Some(tenant), false).await?;
        let allowed = sqlx::query_as::<_, (bool, i64)>(
            "SELECT EXISTS(SELECT FROM data.iam_users u JOIN data.principal_effective_apis e ON e.user_id=u.id
               WHERE u.tenant_id=$1 AND u.id=$2 AND u.status AND e.api_code='POST:/api/v1/idcl/scripts'),
              (extract(epoch FROM statement_timestamp())*1000)::bigint",
        )
        .bind(tenant)
        .bind(actor)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(allowed)
    }

    /// 后台事件没有请求会话，在分发前按生产者提供的租户复核当前套餐。
    pub async fn permits_script_events(&self, tenant_id: uuid::Uuid) -> Result<bool, AppError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM data.tenants t JOIN data.tenant_package_features f
               ON f.package_id = t.package_id WHERE t.id = $1 AND t.enabled
               AND f.feature_key = 'feature.idcl.scripts.manage')",
        )
        .bind(tenant_id)
        .fetch_one(self.database.pool())
        .await?)
    }

    /// 将认证库签发的租户和代次与业务库的当前身份投影在同一快照核对。
    pub(crate) async fn active_principal(
        &self,
        id: &str,
        epoch: i64,
        tenant: uuid::Uuid,
    ) -> Result<ActivePrincipal, AppError> {
        sqlx::query_as(
            "SELECT u.*,s.tenant_id FROM api.auth_find_user($1) u
             CROSS JOIN api.auth_session_scope($1,$2) s
             WHERE s.tenant_id=$3 OR (s.tenant_id IS NULL AND u.bootstrap_admin
                 AND EXISTS (SELECT FROM data.tenants WHERE is_system AND id=$3))",
        )
        .bind(id)
        .bind(epoch)
        .bind(tenant)
        .fetch_optional(self.database.pool())
        .await?
        .ok_or(AppError::Unauthorized)
    }

    pub async fn active_principal_tenant(
        &self,
        id: &str,
        session_epoch: i64,
    ) -> Result<Option<uuid::Uuid>, AppError> {
        sqlx::query_scalar::<_, Option<uuid::Uuid>>("SELECT * FROM api.auth_session_scope($1,$2)")
            .bind(id)
            .bind(session_epoch)
            .fetch_optional(self.database.pool())
            .await?
            .ok_or(AppError::Unauthorized)
    }

    pub async fn find_user_by_id(&self, user_id: &str) -> Result<Option<IamUserRecord>, AppError> {
        Ok(
            sqlx::query_as::<_, IamUserRecord>("SELECT * FROM api.auth_find_user($1)")
                .bind(user_id)
                .fetch_optional(self.database.pool())
                .await?,
        )
    }

    /// 读取自助资料行（用户中心 `GET /api/v1/user-center/info`）。
    ///
    /// Contract:
    /// - 只读展示/联系字段，外加 `status`/`authz_version`（自助写路径要按版本推进凭据）。
    /// - 账号不存在返回 `None`，由服务层映射为 404。
    pub async fn find_user_center_profile(
        &self,
        user_id: &str,
    ) -> Result<Option<UserCenterProfileRecord>, AppError> {
        let mut tx = self.begin().await?;
        let profile = sqlx::query_as::<_, UserCenterProfileRecord>(
            r#"
SELECT id, username, nickname, default_tenant_code, current_package_name, api.is_emergency_reviewer() AS emergency_reviewer, email, phone, avatar, created_at, status, authz_version, roles
FROM data.self_account_profile
WHERE id = $1
"#,
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(profile)
    }

    /// 读取当前用户的头像对象引用（UPG-01 方案 A）。
    ///
    /// Contract:
    /// - 只读**句柄与受保护 DEK**，不返回图片字节；
    /// - 账号不存在返回 `None`；账号存在但从未上传过头像时，三个对象列均为 `NULL`。
    pub async fn find_avatar_object(
        &self,
        user_id: &str,
    ) -> Result<Option<AvatarObjectRow>, AppError> {
        self.database
            .in_context(async |conn| {
                Ok(sqlx::query_as::<_, AvatarObjectRow>(
                    r#"
SELECT avatar_operation_id, avatar_wrapped_dek, avatar_mime
FROM iam_users u JOIN data.self_account_profile me ON me.id=u.id
WHERE u.id = $1
"#,
                )
                .bind(user_id)
                .fetch_optional(conn)
                .await?)
            })
            .await
    }

    /// 保存头像对象引用：对外 URL 与句柄、受保护 DEK、MIME 一次写入。
    ///
    /// Contract:
    /// - **必须经 `api.update_iam_user_avatar`**：运行角色不得直接写业务表
    ///   （由 `verify:ci` 的"运行角色不得直接写业务表"断言守住）；
    /// - 四列同时写入，避免"URL 有了但 DEK 缺失"的不可读状态；
    /// - `avatar` 列继续只放**对外 URL**（该列被用户视图当作图片地址消费，写入 JSON 会破坏展示）；
    /// - 返回 `false` 表示用户不存在。
    #[allow(clippy::too_many_arguments)]
    pub async fn save_avatar_object(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        operation_id: uuid::Uuid,
        wrapped_dek: &str,
        mime: &str,
        avatar_url: &str,
        now: i64,
    ) -> Result<bool, AppError> {
        Ok(sqlx::query_scalar::<_, bool>(
            "SELECT api.update_iam_user_avatar($1, $2, $3, $4, $5, $6)",
        )
        .bind(user_id)
        .bind(operation_id)
        .bind(wrapped_dek)
        .bind(mime)
        .bind(avatar_url)
        .bind(now)
        .fetch_one(&mut **transaction)
        .await?)
    }

    /// 调用前先锁定 iam:user，确保并发头像替换读取到同一事务中的旧句柄。
    pub async fn avatar_object_in_transaction(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
    ) -> Result<Option<AvatarObjectRow>, AppError> {
        Ok(sqlx::query_as::<_, AvatarObjectRow>(
            "SELECT avatar_operation_id, avatar_wrapped_dek, avatar_mime FROM iam_users u JOIN data.self_account_profile me ON me.id=u.id WHERE u.id = $1",
        )
        .bind(user_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// 同上但加事务级互斥，供自助写路径读取"更新前"的 `authz_version`（凭据推进的乐观版本）。
    pub async fn find_user_center_profile_for_update(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
    ) -> Result<Option<UserCenterProfileRecord>, AppError> {
        lock_resource(transaction, "iam:user", user_id).await?;
        Ok(sqlx::query_as::<_, UserCenterProfileRecord>(
            r#"
SELECT id, username, nickname, default_tenant_code, current_package_name, api.is_emergency_reviewer() AS emergency_reviewer, email, phone, avatar, created_at, status, authz_version, roles
FROM data.self_account_profile
WHERE id = $1
"#,
        )
        .bind(user_id)
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// 在资料更新事务内设置本人的默认租户；空串清除偏好，代码失效或归属不符则拒绝整次保存。
    pub async fn set_self_login_tenant(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        code: &str,
    ) -> Result<(), AppError> {
        let allowed: bool = sqlx::query_scalar("SELECT api.set_self_login_tenant($1)")
            .bind(code)
            .fetch_one(&mut **transaction)
            .await?;
        if !allowed {
            return Err(AppError::BadRequest("默认登录租户不可用".into()));
        }
        Ok(())
    }

    /// 更新自助资料（邮箱/手机号，`None` 表示清空）并刷新 `updated_at`，**不**推进 `authz_version`。
    ///
    /// 用户名变化由 `update_user_username` 单独处理（那条路径会推进 `authz_version`，
    /// 因为登录标识属于会话主体，必须让现有会话重新认证）。
    /// 写入统一走 `api.update_iam_user_profile` 合同函数（`SECURITY DEFINER` + 命令审计）。
    pub async fn update_user_center_profile(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: &str,
        email: Option<&str>,
        phone: Option<&str>,
        now_epoch_millis: i64,
        nickname: Option<&str>,
    ) -> Result<(), AppError> {
        let updated =
            sqlx::query_scalar::<_, bool>("SELECT api.update_iam_user_profile($1, $2, $3, $4, $5)")
                .bind(user_id)
                .bind(email)
                .bind(phone)
                .bind(now_epoch_millis)
                .bind(nickname)
                .fetch_one(&mut **transaction)
                .await
                .map_err(map_user_write_error)?;
        if !updated {
            return Err(AppError::NotFound("user does not exist".to_string()));
        }
        Ok(())
    }

    /// 只在绑定了操作者和租户的事务中读取其角色获授的部门子树。
    pub async fn list_departments(
        &self,
        tx: &mut sqlx::PgConnection,
    ) -> Result<Vec<DepartmentRecord>, AppError> {
        let rows = sqlx::query_as::<_, DepartmentRecord>(
            "SELECT * FROM data.visible_departments ORDER BY depth,sort_order,name,id",
        )
        .fetch_all(tx)
        .await?;
        Ok(rows)
    }

    pub async fn visible_department(
        &self,
        group_id: &str,
    ) -> Result<Option<DepartmentRecord>, AppError> {
        let mut tx = self.database.begin().await?;
        let row = sqlx::query_as::<_, DepartmentRecord>(
            "SELECT * FROM data.visible_departments WHERE id=$1 AND can_read_detail",
        )
        .bind(group_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// 在同一数据库快照中校验范围、统计并分页；禁止把无权访问误报成空部门。
    pub async fn department_members(
        &self,
        tx: &mut sqlx::PgConnection,
        id: &str,
        offset: i64,
        limit: i64,
        keyword: &str,
        status: Option<bool>,
    ) -> Result<Option<serde_json::Value>, AppError> {
        let result = sqlx::query_scalar::<_,serde_json::Value>(r#"
WITH members AS (
    SELECT id,username,status,primary_group FROM data.visible_department_members
    WHERE group_id=$1 AND ($4::text='' OR strpos(lower(username),lower($4))>0)
      AND ($5::boolean IS NULL OR status=$5)
), selected AS MATERIALIZED (
    SELECT id,username,status,primary_group FROM members ORDER BY username,id LIMIT $3 OFFSET $2
), page AS (
    SELECT m.id,m.username,m.status,m.primary_group AS "primaryGroup",
        m.id IN (SELECT v.id FROM data.visible_user_memberships v WHERE v.group_id=$1 AND v.can_read_detail) AS "canReadDetail"
    FROM selected m
)
SELECT jsonb_build_object('total',(SELECT count(*) FROM members),'list',
    COALESCE((SELECT jsonb_agg(to_jsonb(page) ORDER BY username,id) FROM page),'[]'::jsonb))
FROM data.visible_departments WHERE id=$1 AND can_read_detail AND can_read_members
"#).bind(id).bind(offset).bind(limit).bind(keyword).bind(status).fetch_optional(tx).await?;
        Ok(result)
    }

    pub async fn list_role_summaries(
        &self,
        tx: &mut sqlx::PgConnection,
    ) -> Result<Vec<RoleSummaryRecord>, AppError> {
        let rows = sqlx::query_as::<_, RoleSummaryRecord>(include_str!("role-summaries.sql"))
            .fetch_all(tx)
            .await?;
        Ok(rows)
    }

    // 单条语句读取授权和属性，撤权时不会拼出不同快照下的角色详情。
    pub async fn scoped_role_detail(
        &self,
        role_id: &str,
    ) -> Result<Option<crate::domain::iam::RoleDetailView>, AppError> {
        let mut tx = self.begin().await?;
        let row = sqlx::query_as::<_, crate::domain::iam::RoleDetailView>(
            r#"
SELECT r.*, rights.keys AS delegable_feature_codes,
  CASE WHEN r.data_scope=5 THEN ARRAY(SELECT g.name::text FROM data.role_selected_departments c
    JOIN data.visible_departments g ON g.id=c.group_id AND g.can_read_detail
    WHERE c.role_id=r.id AND c.tenant_id=data.session_tenant() ORDER BY g.name,g.id) END AS selected_department_names,
  CASE WHEN EXISTS (SELECT FROM data.role_delegation_sources s WHERE s.role_id=r.id)
    AND NOT EXISTS (SELECT FROM data.iam_role_feature_grants g WHERE g.role_id=r.id AND NOT g.feature_key=ANY(rights.keys))
    THEN (SELECT grant_revision FROM data.iam_roles WHERE id=r.id) END AS grant_revision,
  (SELECT COALESCE(jsonb_agg(jsonb_build_object('key', c.feature_key, 'name', c.name, 'module', c.module_code,
      'inPackage', pf.feature_key IS NOT NULL, 'roleGranted', gf.feature_key IS NOT NULL)
      ORDER BY c.module_code, c.sort_order, c.feature_key), '[]'::jsonb)
   FROM data.assignable_package_features c
   LEFT JOIN data.tenant_package_features pf ON pf.package_id=r.package_id AND pf.feature_key=c.feature_key
   LEFT JOIN data.iam_role_feature_grants gf ON gf.role_id=r.id AND gf.feature_key=c.feature_key) AS feature_access,
  ARRAY(SELECT f.feature_key FROM data.iam_role_feature_grants f WHERE f.role_id=r.id ORDER BY 1) AS feature_codes,
  effective.features AS effective_feature_codes,
  ARRAY(SELECT o.api_code FROM data.iam_role_api_overrides o WHERE o.role_id=r.id AND o.override_mode='allow' ORDER BY 1) AS api_allow_codes,
  ARRAY(SELECT o.api_code FROM data.iam_role_api_overrides o WHERE o.role_id=r.id AND o.override_mode='deny' ORDER BY 1) AS api_deny_codes,
  ARRAY(SELECT e.api_code FROM data.iam_role_effective_api_grants e WHERE e.role_id=r.id AND EXISTS (
    SELECT FROM data.iam_feature_api_links links WHERE links.feature_key=ANY(effective.features) AND links.api_code=e.api_code
  ) ORDER BY 1) AS effective_api_codes
FROM data.visible_role_directory r CROSS JOIN LATERAL (
    SELECT ARRAY(SELECT d.feature_key FROM data.delegable_role_features d WHERE d.role_id=r.id ORDER BY 1) AS keys
) rights CROSS JOIN LATERAL (
    SELECT ARRAY(SELECT f.feature_key FROM data.iam_role_feature_grants f
        JOIN data.tenant_package_features pf USING(feature_key)
        WHERE f.role_id=r.id AND pf.package_id=r.package_id ORDER BY 1) AS features
) effective WHERE r.id=$1 AND r.can_read_detail
"#,
        )
        .bind(role_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// 在写事务内仅查当前部门和请求中选定的候选项。
    pub async fn list_role_options(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        group: &str,
        requested: &[String],
    ) -> Result<Vec<RoleOptionRecord>, AppError> {
        Ok(sqlx::query_as::<_, RoleOptionRecord>(
            r#"
SELECT id, group_id FROM data.user_creation_roles WHERE group_id=$1 AND id=ANY($2)
UNION ALL
SELECT id, group_id FROM data.iam_roles
WHERE data.session_tenant() IS NULL AND status AND assignable AND group_id=$1 AND id=ANY($2)
"#,
        )
        .bind(group)
        .bind(requested)
        .fetch_all(&mut **tx)
        .await?)
    }

    pub async fn find_user_row(&self, user_id: &str) -> Result<Option<UserRowRecord>, AppError> {
        self.database
            .in_context(async |conn| {
                Ok(sqlx::query_as::<_, UserRowRecord>(
                    r#"
SELECT
  u.id,
  u.username,
  u.email,
  u.phone,
  u.avatar,
  u.status,
  u.bootstrap_admin,
  g.id AS group_id,
  g.name AS group_name,
  u.created_at AS create_time,
  u.invitation_code_id
FROM iam_users u
LEFT JOIN iam_user_group_members m ON m.user_id = u.id AND m.primary_group = TRUE
LEFT JOIN iam_user_groups g ON g.id = m.group_id
WHERE u.id = $1
"#,
                )
                .bind(user_id)
                .fetch_optional(conn)
                .await?)
            })
            .await
    }

    pub async fn list_user_role_refs(
        &self,
        user_id: &str,
    ) -> Result<Vec<UserRoleRefRecord>, AppError> {
        self.database
            .in_context(async |conn| {
                Ok(sqlx::query_as::<_, UserRoleRefRecord>(
                    r#"
SELECT DISTINCT r.id, r.code, r.name
FROM iam_user_role_bindings b
INNER JOIN iam_roles r ON r.id = b.role_id
WHERE b.user_id = $1
ORDER BY r.name
"#,
                )
                .bind(user_id)
                .fetch_all(conn)
                .await?)
            })
            .await
    }

    pub async fn list_user_resource_ids(&self, user_id: &str) -> Result<Vec<String>, AppError> {
        let mut transaction = self.database.begin().await?;
        let ids = sqlx::query_scalar::<_, String>(
            r#"
SELECT resource_id
FROM user_resources
WHERE user_id = $1
ORDER BY resource_id
"#,
        )
        .bind(user_id)
        .fetch_all(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(ids)
    }

    pub async fn list_invitation_rows(&self) -> Result<Vec<InvitationRecord>, AppError> {
        self.database
            .in_context(async |conn| {
                Ok(sqlx::query_as::<_, InvitationRecord>(
                    r#"
SELECT
  i.id,
  i.name,
  i.description,
  i.target_group_id,
  i.default_scope::text AS default_scope,
  g.name AS target_group_name,
  i.status,
  i.usage_limit,
  i.usage_count,
  i.expires_at,
  i.created_at,
  i.created_by_user_id,
  u.username AS created_by_username,
  string_agg(r.name, ',' ORDER BY r.name) AS role_names_csv
FROM iam_invitation_codes i
LEFT JOIN iam_user_groups g ON g.id = i.target_group_id
LEFT JOIN iam_users u ON u.id = i.created_by_user_id
LEFT JOIN iam_invitation_code_roles ir ON ir.invitation_code_id = i.id
LEFT JOIN iam_roles r ON r.id = ir.role_id
WHERE i.tenant_id=data.session_tenant() AND i.created_by_user_id=current_setting('adms.actor_id',true)
GROUP BY
  i.id, i.name, i.description, i.target_group_id, g.name, i.status,
  i.usage_limit, i.usage_count, i.expires_at, i.created_at,
  i.created_by_user_id, u.username
ORDER BY i.created_at DESC
"#,
                )
                .fetch_all(conn)
                .await?)
            })
            .await
    }

    pub async fn user_has_effective_api_grant(
        &self,
        user_id: &str,
        api_code: &str,
    ) -> Result<bool, AppError> {
        use crate::security::audit_context;
        if let (Some(context), Some(revision)) =
            (audit_context::current(), audit_context::session_revision())
            && let Some(tenant) = context.tenant_id
            && !context.platform_scope
            && audit_context::SHADOW.try_with(|_| ()).is_err()
        {
            if context.actor_id != user_id || revision.expires_at <= crate::time::now_epoch_millis()
            {
                return Err(AppError::Unauthorized);
            }
            return Ok(
                sqlx::query_scalar("SELECT api.permits_request($1,$2,$3,$4,$5)")
                    .bind(tenant)
                    .bind(user_id)
                    .bind(revision.version)
                    .bind(revision.epoch)
                    .bind(api_code)
                    .fetch_one(self.database.pool())
                    .await?,
            );
        }
        self.database
            .in_context(async |conn| {
                Ok(sqlx::query_scalar::<_, bool>(
                    r#"
SELECT EXISTS(SELECT 1 FROM data.principal_effective_apis WHERE user_id = $1 AND api_code = $2)
"#,
                )
                .bind(user_id)
                .bind(api_code)
                .fetch_one(conn)
                .await?)
            })
            .await
    }
}

fn map_role_write_error(error: sqlx::Error) -> AppError {
    if matches!(&error, sqlx::Error::Database(database_error) if database_error.is_unique_violation())
    {
        return AppError::Conflict("role already exists".to_string());
    }
    error.into()
}

fn map_user_group_write_error(error: sqlx::Error) -> AppError {
    if matches!(&error, sqlx::Error::Database(database_error) if database_error.is_unique_violation())
    {
        return AppError::Conflict("user group code already exists".to_string());
    }
    error.into()
}

fn map_invitation_write_error(error: sqlx::Error) -> AppError {
    if matches!(&error, sqlx::Error::Database(database_error) if database_error.is_unique_violation())
    {
        return AppError::Conflict("invitation already exists".to_string());
    }
    error.into()
}

fn map_user_write_error(error: sqlx::Error) -> AppError {
    if matches!(&error, sqlx::Error::Database(database_error) if database_error.is_unique_violation())
    {
        return AppError::Conflict("username already exists".to_string());
    }
    error.into()
}
