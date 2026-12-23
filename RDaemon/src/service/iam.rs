mod role_features;
mod users;

use axum::http::HeaderMap;
use serde::Serialize;
use sqlx::{Postgres, Transaction};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use uuid::Uuid;

use crate::domain::iam::{
    AuthorizedPrincipal, BatchDeleteResultView, CurrentUserView, DepartmentNodeView,
    DepartmentRecord, FeatureApiLinkRecord, FeatureCatalogRecord, FeatureDependencyRecord,
    INVITATION_STATUS_ACTIVE, IamMutationResultView, InvitationCreateRequest,
    InvitationCreateResultView, InvitationRowView, InvitationStatusUpdateRequest,
    ResetPasswordResultView, RoleDetailView, RoleSaveRequest, RoleSummaryRecord, RoleSummaryView,
    UserBatchDeleteRequest, UserGroupSaveRequest, UserRoleRefView, UserRowRecord, UserRowView,
    UserSaveRequest, UserStatusUpdateRequest,
};
use crate::error::AppError;
use crate::repository::iam::{
    AdminUserUpdateValues, AdminUserWriteValues, IamRepository, RoleWriteValues,
    UserGroupWriteValues,
};
use crate::security::api_catalog::{API_ENDPOINTS, ApiAccess, is_retired};
use crate::security::input::{
    normalize_catalog_codes, normalize_identifier, normalize_optional_multiline,
    normalize_required_single_line, validate_password_strength,
};
use crate::service::audit::AuditService;
use crate::service::auth::AuthService;
use crate::service::credential_commit::{
    CredentialAdvance, CredentialCommit, CredentialCreate, CredentialRevoke,
};
use crate::state::AppState;
use crate::time::now_epoch_millis;

const MAX_ROLE_ID_BYTES: usize = 64;
const MAX_ROLE_NAME_BYTES: usize = 128;
const MAX_ROLE_CODE_BYTES: usize = 128;
const MAX_ROLE_DESCRIPTION_BYTES: usize = 1000;
const MAX_GROUP_ID_BYTES: usize = 64;
const MAX_CATALOG_CODE_BYTES: usize = 128;
const MAX_CATALOG_SELECTIONS: usize = 512;
const ROLE_CODE_GENERATION_ATTEMPTS: usize = 20;
const ROLE_CREATED_EVENT: &str = "iam.role.created";
const ROLE_UPDATED_EVENT: &str = "iam.role.updated";
const ROLE_DELETED_EVENT: &str = "iam.role.deleted";
const USER_GROUP_CREATED_EVENT: &str = "iam.user_group.created";
const USER_GROUP_UPDATED_EVENT: &str = "iam.user_group.updated";
const USER_GROUP_DELETED_EVENT: &str = "iam.user_group.deleted";
const INVITATION_CREATED_EVENT: &str = "iam.invitation.created";
const MAX_INVITATION_NAME_BYTES: usize = 128;
const MAX_INVITATION_DESCRIPTION_BYTES: usize = 1000;
const MAX_INVITATION_ROLE_SELECTIONS: usize = 64;
const MAX_INVITATION_USAGE_LIMIT: i32 = 100_000;
const MAX_USER_GROUP_ID_BYTES: usize = 64;
const MAX_USER_GROUP_NAME_BYTES: usize = 128;
const MAX_USER_GROUP_CODE_BYTES: usize = 128;
const MAX_USER_GROUP_REMARK_BYTES: usize = 1000;
const MAX_USER_GROUP_PATH_BYTES: usize = 1024;
const MAX_USER_ID_BYTES: usize = 64;
const MAX_USERNAME_BYTES: usize = 128;
const MAX_USER_EMAIL_BYTES: usize = 255;
const MAX_USER_PHONE_BYTES: usize = 64;
const MAX_USER_ROLE_SELECTIONS: usize = 64;
const MAX_USER_RESOURCE_SELECTIONS: usize = 2000;
const MAX_USER_RESOURCE_ID_BYTES: usize = 64;
const MAX_BATCH_DELETE_IDS: usize = 500;
/// Length (bytes) of a generated random password; produces a URL-safe token above the min policy.
const RESET_PASSWORD_TOKEN_BYTES: usize = 32;
const USER_CREATED_EVENT: &str = "iam.user.created";
const USER_UPDATED_EVENT: &str = "iam.user.updated";
const USER_STATUS_UPDATED_EVENT: &str = "iam.user.status_updated";
const USER_PASSWORD_RESET_EVENT: &str = "iam.user.password_reset";
const USER_DELETED_EVENT: &str = "iam.user.deleted";
const USER_BATCH_DELETED_EVENT: &str = "iam.user.batch_deleted";
const INVITATION_STATUS_UPDATED_EVENT: &str = "iam.invitation.status_updated";
const INVITATION_DELETED_EVENT: &str = "iam.invitation.deleted";
/// Invitation lifecycle statuses an admin may set, mirroring the frontend contract.
const INVITATION_STATUS_INACTIVE: &str = "inactive";
const INVITATION_STATUS_REVOKED: &str = "revoked";

struct ValidatedRoleSave {
    id: Option<String>,
    name: String,
    code: Option<String>,
    description: String,
    group_id: String,
    status: bool,
    feature_codes: Vec<String>,
    api_allow_codes: Vec<String>,
    api_deny_codes: Vec<String>,
    op_token: String,
}

struct CompiledRoleAuthorization {
    feature_codes: Vec<String>,
    effective_api_codes: Vec<String>,
}

struct ValidatedUserGroupSave {
    id: Option<String>,
    name: String,
    code: Option<String>,
    parent_id: Option<String>,
    remark: Option<String>,
    sort_order: i32,
    status: bool,
    op_token: String,
}

struct ValidatedInvitationCreate {
    default_scope: crate::domain::iam::MemberScope,
    name: String,
    description: Option<String>,
    target_group_id: String,
    usage_limit: i32,
    expires_at: Option<i64>,
    role_ids: Vec<String>,
    op_token: String,
}

struct ValidatedUserSave {
    id: Option<String>,
    username: String,
    password: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    group_id: Option<String>,
    status: bool,
    role_ids: Vec<String>,
    resource_ids: Vec<String>,
    op_token: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RoleMutationAuditDetail<'a> {
    action: &'static str,
    role_id: &'a str,
    role_code: &'a str,
    group_id: Option<&'a str>,
    status: Option<bool>,
    feature_count: usize,
    api_allow_count: usize,
    api_deny_count: usize,
    effective_api_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UserGroupMutationAuditDetail<'a> {
    action: &'static str,
    group_id: &'a str,
    group_code: &'a str,
    parent_id: Option<&'a str>,
    status: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InvitationMutationAuditDetail<'a> {
    action: &'static str,
    invitation_id: &'a str,
    target_group_id: &'a str,
    usage_limit: i32,
    role_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UserMutationAuditDetail<'a> {
    action: &'static str,
    user_id: &'a str,
    target_username: &'a str,
    group_id: Option<&'a str>,
    status: Option<bool>,
    role_count: Option<usize>,
    resource_count: Option<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InvitationStatusAuditDetail<'a> {
    action: &'static str,
    invitation_id: &'a str,
    status: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UserBatchDeleteAuditDetail {
    action: &'static str,
    requested_count: usize,
    deleted_count: usize,
}

#[derive(Clone)]
pub struct IamService {
    state: AppState,
    repository: IamRepository,
}

impl crate::password_policy::PasswordPolicy {
    pub fn expiry_status(self, changed: i64, now: i64) -> (bool, Option<u32>) {
        if self.expiry_days == 0 {
            return (false, None);
        }
        const DAY: i64 = 86_400_000;
        let remaining = changed
            .saturating_add(i64::from(self.expiry_days) * DAY)
            .saturating_sub(now);
        if remaining <= 0 {
            return (true, None);
        }
        let days = ((remaining - 1) / DAY + 1).min(i64::from(u32::MAX)) as u32;
        (false, (days <= self.warning_days).then_some(days))
    }
}

impl IamService {
    pub fn new(state: AppState) -> Self {
        let repository = IamRepository::new(state.data_access.database().clone());
        Self { state, repository }
    }

    fn credential_commit(&self) -> CredentialCommit {
        CredentialCommit::new(&self.state)
    }

    pub async fn current_user(
        &self,
        principal: AuthorizedPrincipal,
    ) -> Result<CurrentUserView, AppError> {
        let directory = self
            .repository
            .principal_directory(&principal.user_id, principal.authz_version)
            .await?;
        Ok(CurrentUserView {
            shadow_id: principal.shadow_id,
            screen_lock_id: principal.screen_lock_id,
            login_ip: principal.login_ip,
            login_time: crate::service::remote::millis_to_rfc3339(principal.login_time),
            pwd_expired: principal.pwd_expired,
            pwd_warning_days: principal.pwd_warning_days,
            tenant_code: directory.tenant_code,
            nickname: directory.nickname,
            session_id: principal.session_id,
            id: principal.user_id,
            username: principal.username,
            roles: directory.roles,
            role_names: directory.role_names,
            permissions: directory.permissions,
            resource_ids: Vec::new(),
            authz_version: principal.authz_version,
            remote_protocols: Vec::new(),
            remote_device_types: Vec::new(),
            avatar: principal.avatar,
            primary_group_id: directory.primary_group_id,
            primary_group_name: directory.primary_group_name,
            bootstrap_admin: principal.bootstrap_admin,
        })
    }

    pub async fn department_tree(&self) -> Result<Vec<DepartmentNodeView>, AppError> {
        super::read_models::directory(&self.state, "departments", async |tx| {
            let records = self.repository.list_departments(tx).await?;
            Ok(build_department_tree(records))
        })
        .await
    }

    pub async fn department_detail(&self, group_id: &str) -> Result<DepartmentNodeView, AppError> {
        let group_id = validate_id(group_id, "group id")?;
        let record = self
            .repository
            .visible_department(&group_id)
            .await?
            .ok_or_else(|| AppError::NotFound("部门不存在或不可见".to_string()))?;
        Ok(record.into_view(Vec::new()))
    }

    /// 仅返回该部门中获准查看的直属用户；不存在或无权查看时返回相同的 404。
    pub async fn department_members(
        &self,
        group_id: &str,
        page: u32,
        page_size: u32,
        keyword: &str,
        status: Option<bool>,
    ) -> Result<serde_json::Value, AppError> {
        let group_id = validate_id(group_id, "group id")?;
        let keyword = keyword.trim();
        if !(1..=1_000_000).contains(&page)
            || !(1..=100).contains(&page_size)
            || keyword.chars().count() > 128
            || keyword.chars().any(char::is_control)
        {
            return Err(AppError::BadRequest("分页或用户名筛选无效".into()));
        }
        let source = async |tx: &mut sqlx::PgConnection| {
            self.repository
                .department_members(
                    tx,
                    &group_id,
                    i64::from(page - 1) * i64::from(page_size),
                    i64::from(page_size),
                    keyword,
                    status,
                )
                .await?
                .ok_or_else(|| AppError::NotFound("部门不存在或不可见".into()))
        };
        if page == 1 && keyword.is_empty() && status.is_none() && matches!(page_size, 10 | 20 | 50)
        {
            return super::read_models::member_page(&self.state, &group_id, page_size, source)
                .await;
        }
        self.state.data_access.database().in_context(source).await
    }

    pub async fn role_list(&self) -> Result<Vec<RoleSummaryView>, AppError> {
        super::read_models::directory(&self.state, "roles", async |tx| {
            Ok(self
                .repository
                .list_role_summaries(tx)
                .await?
                .iter()
                .map(RoleSummaryRecord::to_view)
                .collect())
        })
        .await
    }

    pub async fn role_detail(&self, role_id: &str) -> Result<RoleDetailView, AppError> {
        let role_id = validate_id(role_id, "role id")?;
        self.repository
            .scoped_role_detail(&role_id)
            .await?
            .ok_or_else(|| AppError::NotFound("角色不存在或不可见".into()))
    }

    /// 仅修改启停状态，保留未提交的属性。
    pub async fn set_status(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        patch: crate::domain::EnabledPatch,
    ) -> Result<RoleDetailView, AppError> {
        let id = crate::security::input::normalize_identifier(&patch.id, "id", 64)?;
        let token = crate::security::input::normalize_required_single_line(
            &patch.op_token,
            "op token",
            512,
        )?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &token,
                crate::security::op_token_scope::USAGE_ROLE_WRITE,
            )
            .await?;
        let mut transaction = self.state.data_access.database().identity_write().await?;
        let role = self
            .repository
            .find_role_for_update(&mut transaction, &id)
            .await?
            .ok_or_else(|| AppError::NotFound("角色不存在".into()))?;
        if role.system_builtin || !role.editable {
            return Err(AppError::Forbidden("内置角色不可修改".into()));
        }
        let now = now_epoch_millis();
        let changed: bool = sqlx::query_scalar("SELECT api.set_iam_roles_status($1,$2,$3)")
            .bind(&id)
            .bind(patch.enabled)
            .bind(now)
            .fetch_one(&mut *transaction)
            .await?;
        if !changed {
            return Err(AppError::Conflict("角色不可修改".into()));
        }
        let affected_users = self
            .repository
            .advance_role_members(&mut transaction, &id, now)
            .await?;
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                ROLE_UPDATED_EVENT,
                "角色状态已更新",
                &id,
                &serde_json::json!({"status":patch.enabled}),
            )
            .await?;
        self.credential_commit()
            .commit_advances(transaction, role_credential_advances(affected_users))
            .await?;
        self.role_detail(&id).await
    }

    /// Saves one role and its feature/API authorization atomically.
    ///
    /// Contract:
    /// - Validates the request before consuming the single-use operation token.
    /// - Recompiles parent/dependency feature closure and effective API grants server-side.
    /// - Persists role data, grants, session invalidation, and audit in one transaction.
    /// - Complexity: O(F + A + L) catalog work plus indexed database writes, where F is
    ///   feature count, A is API count, and L is feature-to-API link count.
    pub async fn save_role(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: RoleSaveRequest,
    ) -> Result<RoleDetailView, AppError> {
        let input = validate_role_save_request(request)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &input.op_token,
                crate::security::op_token_scope::USAGE_ROLE_WRITE,
            )
            .await?;

        let mut transaction = self.state.data_access.database().identity_write().await?;
        let existing = if let Some(role_id) = input.id.as_deref() {
            Some(
                self.repository
                    .find_role_for_update(&mut transaction, role_id)
                    .await?
                    .ok_or_else(|| AppError::NotFound("role does not exist".to_string()))?,
            )
        } else {
            None
        };
        if let Some(role) = existing.as_ref()
            && (role.system_builtin || !role.editable)
        {
            return Err(AppError::Forbidden(
                "built-in role cannot be modified".to_string(),
            ));
        }

        let group = self
            .repository
            .find_role_group_for_update(&mut transaction, &input.group_id)
            .await?
            .ok_or_else(|| AppError::BadRequest("user group does not exist".to_string()))?;
        if !group.allow_member_bind {
            return Err(AppError::Forbidden(
                "user group does not allow role assignment".to_string(),
            ));
        }

        let role_id = existing
            .as_ref()
            .map(|role| role.id.clone())
            .unwrap_or_else(|| format!("role-{}", Uuid::new_v4()));
        let role_code = if let Some(code) = input.code.as_deref() {
            code.to_string()
        } else {
            generate_role_code(&self.repository, &mut transaction, &input.name).await?
        };
        if let Some(owner_id) = self
            .repository
            .role_code_owner_for_update(&mut transaction, &role_code)
            .await?
            && owner_id != role_id
        {
            return Err(AppError::Conflict("role code already exists".to_string()));
        }

        let (feature_records, dependency_records, api_link_records) = self
            .repository
            .list_role_authorization_catalog_in_transaction(&mut transaction)
            .await?;
        let compiled = compile_role_authorization(
            &input.feature_codes,
            &input.api_allow_codes,
            &input.api_deny_codes,
            &feature_records,
            &dependency_records,
            &api_link_records,
        )?;

        let values = RoleWriteValues {
            id: &role_id,
            name: &input.name,
            code: &role_code,
            description: &input.description,
            group_id: &group.id,
            status: input.status,
            now_epoch_millis: now_epoch_millis(),
        };
        if existing.is_some() {
            self.repository
                .update_role(&mut transaction, &values)
                .await?;
        } else {
            self.repository
                .create_role(&mut transaction, &values)
                .await?;
        }
        self.repository
            .replace_role_feature_grants(
                &mut transaction,
                &role_id,
                &compiled.feature_codes,
                values.now_epoch_millis,
            )
            .await?;
        self.repository
            .replace_role_api_overrides(
                &mut transaction,
                &role_id,
                &input.api_allow_codes,
                &input.api_deny_codes,
                values.now_epoch_millis,
            )
            .await?;
        self.repository
            .replace_role_effective_api_grants(
                &mut transaction,
                &role_id,
                &compiled.effective_api_codes,
                values.now_epoch_millis,
            )
            .await?;
        let affected_users = self
            .repository
            .advance_role_members(&mut transaction, &role_id, values.now_epoch_millis)
            .await?;
        let user_count = affected_users.len() as i64;
        let system_builtin = existing.as_ref().is_some_and(|role| role.system_builtin);
        let editable = existing.as_ref().is_none_or(|role| role.editable);
        let deletable = existing.as_ref().is_none_or(|role| role.deletable);
        let assignable = existing.as_ref().is_none_or(|role| role.assignable);
        let detail = RoleDetailView {
            data_scope: sqlx::query_scalar("SELECT data_scope FROM data.iam_roles WHERE id=$1")
                .bind(&role_id)
                .fetch_one(&mut *transaction)
                .await?,
            selected_department_names: None,
            id: role_id.clone(),
            name: input.name.clone(),
            code: role_code.clone(),
            description: input.description.clone(),
            group_id: group.id.clone(),
            group_name: group.name.clone(),
            status: input.status,
            editable,
            deletable,
            assignable,
            system_builtin,
            feature_count: i64::try_from(compiled.feature_codes.len())
                .map_err(AppError::internal_from)?,
            api_count: i64::try_from(compiled.effective_api_codes.len())
                .map_err(AppError::internal_from)?,
            user_count,
            feature_access: None,
            grant_revision: None,
            delegable_feature_codes: Vec::new(),
            feature_codes: compiled.feature_codes.clone(),
            api_allow_codes: input.api_allow_codes.clone(),
            api_deny_codes: input.api_deny_codes.clone(),
            effective_feature_codes: compiled.feature_codes.clone(),
            effective_api_codes: compiled.effective_api_codes.clone(),
        };
        let action = if existing.is_some() {
            "updated"
        } else {
            "created"
        };
        let event_type = if existing.is_some() {
            ROLE_UPDATED_EVENT
        } else {
            ROLE_CREATED_EVENT
        };
        let audit_detail = RoleMutationAuditDetail {
            action,
            role_id: &role_id,
            role_code: &role_code,
            group_id: Some(&group.id),
            status: Some(input.status),
            feature_count: compiled.feature_codes.len(),
            api_allow_count: input.api_allow_codes.len(),
            api_deny_count: input.api_deny_codes.len(),
            effective_api_count: compiled.effective_api_codes.len(),
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                event_type,
                "IAM role authorization changed",
                &role_id,
                &audit_detail,
            )
            .await?;
        self.credential_commit()
            .commit_advances(transaction, role_credential_advances(affected_users))
            .await?;
        Ok(detail)
    }

    /// Deletes one unbound, non-built-in role atomically.
    pub async fn delete_role(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        role_id: &str,
        op_token: &str,
    ) -> Result<IamMutationResultView, AppError> {
        let role_id = normalize_identifier(role_id, "role id", MAX_ROLE_ID_BYTES)?;
        let op_token = normalize_required_single_line(op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::USAGE_ROLE_DELETE,
            )
            .await?;

        let mut transaction = self.repository.begin().await?;
        let role_code = self
            .repository
            .delete_role(&mut transaction, &role_id)
            .await?;
        let audit_detail = RoleMutationAuditDetail {
            action: "deleted",
            role_id: &role_id,
            role_code: &role_code,
            group_id: None,
            status: None,
            feature_count: 0,
            api_allow_count: 0,
            api_deny_count: 0,
            effective_api_count: 0,
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                ROLE_DELETED_EVENT,
                "IAM role deleted",
                &role_id,
                &audit_detail,
            )
            .await?;
        transaction.commit().await?;
        Ok(IamMutationResultView {
            message: "success".to_string(),
        })
    }

    /// Creates or updates a user group atomically.
    ///
    /// Mirrors the role write chain: validate → consume op-token → transaction → built-in/parent
    /// guards → derive path/depth from parent → write → in-transaction audit → commit. Returns
    /// the resulting group view for the frontend `DepartmentNode` contract.
    pub async fn save_user_group(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: UserGroupSaveRequest,
    ) -> Result<DepartmentNodeView, AppError> {
        let input = validate_user_group_save_request(request)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &input.op_token,
                crate::security::op_token_scope::USAGE_USER_GROUP_WRITE,
            )
            .await?;

        let mut transaction = self.repository.begin().await?;

        // Existing group for update, enforcing built-in protection on edit.
        let existing = if let Some(group_id) = input.id.as_deref() {
            let record = self
                .repository
                .find_user_group_for_update(&mut transaction, group_id)
                .await?
                .ok_or_else(|| AppError::NotFound("user group does not exist".to_string()))?;
            if record.system_builtin || !record.editable {
                return Err(AppError::Forbidden(
                    "built-in user group cannot be modified".to_string(),
                ));
            }
            Some(record)
        } else {
            None
        };

        let code = match input.code {
            Some(code) => code,
            None => match existing.as_ref() {
                Some(record) => record.code.clone(),
                None => {
                    generate_user_group_code(&self.repository, &mut transaction, &input.name)
                        .await?
                }
            },
        };

        let group_id = existing
            .as_ref()
            .map(|record| record.id.clone())
            .unwrap_or_else(|| format!("grp-{}", Uuid::new_v4()));

        // Resolve parent (if any), lock it, and derive path/depth from it. A group cannot be its
        // own parent, and a moved subtree may not be reparented under itself or a descendant.
        let parent = match input.parent_id.as_deref() {
            Some(parent_id) => {
                if parent_id == group_id {
                    return Err(AppError::BadRequest(
                        "user group cannot be its own parent".to_string(),
                    ));
                }
                let parent = self
                    .repository
                    .find_user_group_for_update(&mut transaction, parent_id)
                    .await?
                    .ok_or_else(|| {
                        AppError::BadRequest("parent user group does not exist".to_string())
                    })?;
                if let Some(existing) = existing.as_ref()
                    && is_descendant_path(&parent.path, &existing.path)
                {
                    return Err(AppError::BadRequest(
                        "user group cannot be moved under its own descendant".to_string(),
                    ));
                }
                Some(parent)
            }
            None => None,
        };

        let depth = parent.as_ref().map(|parent| parent.depth + 1).unwrap_or(0);
        let path = build_group_path(parent.as_ref().map(|parent| parent.path.as_str()), &code);
        if path.len() > MAX_USER_GROUP_PATH_BYTES {
            return Err(AppError::BadRequest(
                "user group path exceeds maximum depth".to_string(),
            ));
        }

        // Enforce global code uniqueness beyond the DB constraint, for a clean 409 message.
        if let Some(owner_id) = self
            .repository
            .user_group_code_owner_for_update(&mut transaction, &code)
            .await?
            && owner_id != group_id
        {
            return Err(AppError::Conflict(
                "user group code already exists".to_string(),
            ));
        }

        let now = now_epoch_millis();
        let values = UserGroupWriteValues {
            id: &group_id,
            name: &input.name,
            code: &code,
            parent_id: parent.as_ref().map(|parent| parent.id.as_str()),
            path: &path,
            depth,
            sort_order: input.sort_order,
            status: input.status,
            remark: input.remark.as_deref(),
            now_epoch_millis: now,
        };
        let (event_type, action) = if existing.is_some() {
            self.repository
                .update_user_group(&mut transaction, &values)
                .await?;
            (USER_GROUP_UPDATED_EVENT, "updated")
        } else {
            self.repository
                .create_user_group(&mut transaction, &values)
                .await?;
            (USER_GROUP_CREATED_EVENT, "created")
        };

        let audit_detail = UserGroupMutationAuditDetail {
            action,
            group_id: &group_id,
            group_code: &code,
            parent_id: parent.as_ref().map(|parent| parent.id.as_str()),
            status: Some(input.status),
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                event_type,
                "IAM user group changed",
                &group_id,
                &audit_detail,
            )
            .await?;
        let result = self
            .repository
            .find_department_in_transaction(&mut transaction, &group_id)
            .await?
            .ok_or(AppError::Internal)?
            .into_view(Vec::new());
        transaction.commit().await?;
        Ok(result)
    }

    /// Creates an invitation code atomically and returns the one-time plaintext code.
    ///
    /// Mirrors the role write chain: validate → op-token → transaction → target-group guard →
    /// generate + HMAC code → write code + roles → in-transaction audit → commit. The plaintext
    /// code is returned exactly once; only its HMAC hash is persisted.
    pub async fn create_invitation(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: InvitationCreateRequest,
    ) -> Result<InvitationCreateResultView, AppError> {
        let mut input = validate_invitation_create_request(request)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &input.op_token,
                crate::security::op_token_scope::USAGE_INVITATION_CREATE,
            )
            .await?;

        // Resolve the acting principal's user record to stamp created_by fields.
        let creator = self
            .repository
            .find_user_by_id(&principal.user_id)
            .await?
            .ok_or(AppError::Unauthorized)?;

        let mut transaction = self.repository.begin().await?;

        // Target group must exist and allow member binding.
        let group = self
            .repository
            .find_group_binding_target_for_update(&mut transaction, &input.target_group_id)
            .await?
            .ok_or_else(|| AppError::BadRequest("target user group does not exist".to_string()))?;
        if !group.allow_member_bind {
            return Err(AppError::Forbidden(
                "target user group does not allow member binding".to_string(),
            ));
        }

        if input.role_ids.is_empty() {
            let member: Option<String> = sqlx::query_scalar(
                "SELECT r.id FROM data.user_creation_roles c JOIN data.iam_roles r ON r.id=c.id
                 WHERE c.group_id=$1 AND r.tenant_role_key='tenant.member'",
            )
            .bind(&group.id)
            .fetch_optional(&mut *transaction)
            .await?;
            input.role_ids.push(
                member.ok_or_else(|| {
                    AppError::Forbidden("当前部门没有可委派的普通成员角色".into())
                })?,
            );
        }

        // 邀请者只能委派该部门内已获准的角色。
        let assignable_roles = self
            .repository
            .list_role_options(&mut transaction, &group.id, &input.role_ids)
            .await?
            .into_iter()
            .filter(|role| role.group_id == group.id)
            .map(|role| role.id)
            .collect::<HashSet<_>>();
        for role_id in &input.role_ids {
            if !assignable_roles.contains(role_id) {
                return Err(AppError::BadRequest(
                    "role does not belong to the target user group".to_string(),
                ));
            }
        }

        // Generate a random plaintext code and store only its HMAC hash.
        let plain_code = crate::security::crypto::generate_url_token(24).map_err(AppError::from)?;
        let code_hash = AuthService::new(self.state.clone()).invitation_code_hash(&plain_code)?;

        let now = now_epoch_millis();
        let invitation_id = format!("inv-{}", Uuid::new_v4());
        let values = crate::repository::iam::InvitationWriteValues {
            default_scope: input.default_scope.as_str(),
            id: &invitation_id,
            code_hash: &code_hash,
            name: &input.name,
            description: input.description.as_deref(),
            target_group_id: &group.id,
            status: INVITATION_STATUS_ACTIVE,
            usage_limit: input.usage_limit,
            expires_at: input.expires_at,
            created_by_user_id: &creator.id,
            created_by_group_id: &group.id,
            now_epoch_millis: now,
        };
        self.repository
            .create_invitation(&mut transaction, &values)
            .await?;
        for role_id in &input.role_ids {
            self.repository
                .create_invitation_role(&mut transaction, &invitation_id, role_id, now)
                .await?;
        }

        let audit_detail = InvitationMutationAuditDetail {
            action: "created",
            invitation_id: &invitation_id,
            target_group_id: &group.id,
            usage_limit: input.usage_limit,
            role_count: input.role_ids.len(),
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                INVITATION_CREATED_EVENT,
                "IAM invitation created",
                &invitation_id,
                &audit_detail,
            )
            .await?;

        let record = self
            .repository
            .find_invitation_in_transaction(&mut transaction, &invitation_id)
            .await?
            .ok_or(AppError::Internal)?;
        transaction.commit().await?;

        Ok(InvitationCreateResultView {
            plain_code,
            invitation: invitation_record_to_view(record),
        })
    }

    /// Deletes one leaf, non-built-in user group with no member or role bindings, atomically.
    pub async fn delete_user_group(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        group_id: &str,
        op_token: &str,
    ) -> Result<IamMutationResultView, AppError> {
        if principal.tenant_id.is_none() || principal.bootstrap_admin {
            return Err(AppError::Forbidden("需要租户身份".into()));
        }
        let group_id = normalize_identifier(group_id, "group id", MAX_USER_GROUP_ID_BYTES)?;
        let op_token = normalize_required_single_line(op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::USAGE_USER_GROUP_DELETE,
            )
            .await?;

        let mut transaction = self.repository.begin().await?;
        self.repository
            .delete_user_group(&mut transaction, &group_id)
            .await?;
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                USER_GROUP_DELETED_EVENT,
                "删除部门",
                &group_id,
                &serde_json::json!({"action": "deleted", "groupId": group_id}),
            )
            .await?;
        transaction.commit().await?;
        Ok(IamMutationResultView {
            message: "success".to_string(),
        })
    }

    /// Updates one invitation code's lifecycle status atomically.
    pub async fn update_invitation_status(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        invitation_id: &str,
        request: InvitationStatusUpdateRequest,
    ) -> Result<InvitationRowView, AppError> {
        let invitation_id =
            normalize_identifier(invitation_id, "invitation id", MAX_USER_ID_BYTES)?;
        let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;
        let status = normalize_invitation_status(&request.status)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::USAGE_INVITATION_STATUS_UPDATE,
            )
            .await?;

        let mut transaction = self.repository.begin().await?;
        let invitation = self
            .repository
            .find_invitation_for_update(&mut transaction, &invitation_id)
            .await?
            .ok_or_else(|| AppError::NotFound("invitation code does not exist".to_string()))?;
        // A revoked invitation is terminal and cannot be reactivated.
        if invitation.status == INVITATION_STATUS_REVOKED {
            return Err(AppError::Conflict(
                "revoked invitation cannot change status".to_string(),
            ));
        }
        self.repository
            .set_invitation_status(&mut transaction, &invitation.id, status)
            .await?;
        let audit_detail = InvitationStatusAuditDetail {
            action: "status_updated",
            invitation_id: &invitation.id,
            status,
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                INVITATION_STATUS_UPDATED_EVENT,
                "IAM invitation status changed",
                &invitation.id,
                &audit_detail,
            )
            .await?;
        transaction.commit().await?;

        let record = self
            .repository
            .list_invitation_rows()
            .await?
            .into_iter()
            .find(|row| row.id == invitation_id)
            .ok_or(AppError::Internal)?;
        Ok(invitation_record_to_view(record))
    }

    /// Deletes one unused invitation code atomically. Codes that have already been consumed are
    /// preserved for audit traceability and must be revoked instead.
    pub async fn delete_invitation(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        invitation_id: &str,
        op_token: &str,
    ) -> Result<IamMutationResultView, AppError> {
        let invitation_id =
            normalize_identifier(invitation_id, "invitation id", MAX_USER_ID_BYTES)?;
        let op_token = normalize_required_single_line(op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::USAGE_INVITATION_DELETE,
            )
            .await?;

        let mut transaction = self.repository.begin().await?;
        let invitation = self
            .repository
            .find_invitation_for_update(&mut transaction, &invitation_id)
            .await?
            .ok_or_else(|| AppError::NotFound("invitation code does not exist".to_string()))?;
        if invitation.usage_count > 0 {
            return Err(AppError::Conflict(
                "used invitation cannot be deleted; revoke it instead".to_string(),
            ));
        }
        self.repository
            .delete_invitation(&mut transaction, &invitation.id)
            .await?;
        let audit_detail = InvitationStatusAuditDetail {
            action: "deleted",
            invitation_id: &invitation.id,
            status: &invitation.status,
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                INVITATION_DELETED_EVENT,
                "IAM invitation deleted",
                &invitation.id,
                &audit_detail,
            )
            .await?;
        transaction.commit().await?;
        Ok(IamMutationResultView {
            message: "success".to_string(),
        })
    }

    pub async fn user_detail(&self, user_id: &str) -> Result<UserRowView, AppError> {
        let user_id = validate_id(user_id, "user id")?;
        let record = self
            .repository
            .find_user_row(&user_id)
            .await?
            .ok_or_else(|| AppError::BadRequest("user does not exist".to_string()))?;
        self.user_view(record).await
    }

    pub async fn invitation_list(&self) -> Result<Vec<InvitationRowView>, AppError> {
        Ok(self
            .repository
            .list_invitation_rows()
            .await?
            .into_iter()
            .map(invitation_record_to_view)
            .collect())
    }

    /// Authenticates the current request and returns a stable principal snapshot.
    ///
    /// Contract:
    /// - Requires a valid main session cookie.
    /// - Rejects disabled users.
    /// - Rejects sessions whose `authz_version_snapshot` differs from the current user record.
    /// - Complexity: O(1) application work plus two indexed database lookups.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<AuthorizedPrincipal, AppError> {
        let session = AuthService::new(self.state.clone())
            .current_session(headers)
            .await?;
        self.authenticate_session(&session).await
    }

    async fn authenticate_session(
        &self,
        session: &crate::domain::auth::CurrentSession,
    ) -> Result<AuthorizedPrincipal, AppError> {
        let user = &session.subject;
        if !user.is_enabled()
            || user.id != session.user_id
            || session.authz_version_snapshot != user.authz_version
        {
            return Err(AppError::Unauthorized);
        }

        let bootstrap_admin = user.is_bootstrap_admin();
        let policy = crate::service::system::SystemService::new(self.state.clone())
            .password_policy()
            .await?;
        let (pwd_expired, pwd_warning_days) =
            policy.expiry_status(session.password_changed_at, crate::time::now_epoch_millis());
        Ok(AuthorizedPrincipal {
            avatar: user.avatar.clone(),
            shadow_id: session.shadow_id,
            login_ip: session.login_ip.clone(),
            login_time: session.created_at,
            lock_password_set: session.lock_password_set,
            screen_lock_id: session.screen_lock_id.clone(),
            session_expires_at: session.expires_at,
            session_epoch: session.session_epoch,
            authz_version: user.authz_version,
            pwd_expired,
            pwd_warning_days,
            session_id: session.session_id.clone(),
            tenant_id: session.tenant_id,
            user_id: user.id.clone(),
            username: user.username.clone(),
            bootstrap_admin,
        })
    }

    pub async fn has_api_grant(
        &self,
        principal: &AuthorizedPrincipal,
        api_code: &str,
    ) -> Result<bool, AppError> {
        self.repository
            .user_has_effective_api_grant(&principal.user_id, api_code)
            .await
    }

    async fn user_view(&self, record: UserRowRecord) -> Result<UserRowView, AppError> {
        let roles = self
            .repository
            .list_user_role_refs(&record.id)
            .await?
            .into_iter()
            .map(UserRoleRefView::from)
            .collect::<Vec<_>>();
        let role_ids = roles.iter().map(|role| role.id.clone()).collect();
        let role_names = roles.iter().map(|role| role.name.clone()).collect();
        let resource_ids = self.repository.list_user_resource_ids(&record.id).await?;

        Ok(UserRowView {
            id: record.id,
            username: record.username,
            email: record.email.unwrap_or_default(),
            phone: record.phone.unwrap_or_default(),
            avatar: record.avatar.unwrap_or_default(),
            status: record.status,
            bootstrap_admin: record.bootstrap_admin,
            group_id: record.group_id.unwrap_or_default(),
            group_name: record.group_name.unwrap_or_default(),
            role_ids,
            roles,
            role_names,
            resource_ids,
            create_time: record.create_time,
            invitation_code_id: record.invitation_code_id.unwrap_or_default(),
        })
    }
}

fn validate_role_save_request(request: RoleSaveRequest) -> Result<ValidatedRoleSave, AppError> {
    let id = match request.id {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(normalize_identifier(&value, "role id", MAX_ROLE_ID_BYTES)?),
        None => None,
    };
    let name = normalize_required_single_line(&request.name, "role name", MAX_ROLE_NAME_BYTES)?;
    let code = if request.code.trim().is_empty() {
        None
    } else {
        Some(normalize_identifier(
            &request.code,
            "role code",
            MAX_ROLE_CODE_BYTES,
        )?)
    };
    let description = normalize_optional_multiline(
        &request.description,
        "role description",
        MAX_ROLE_DESCRIPTION_BYTES,
    )?;
    let group_id = normalize_identifier(&request.group_id, "group id", MAX_GROUP_ID_BYTES)?;
    let feature_codes = normalize_catalog_codes(
        &request.feature_codes,
        "feature codes",
        MAX_CATALOG_SELECTIONS,
        MAX_CATALOG_CODE_BYTES,
    )?;
    let api_allow_codes = normalize_catalog_codes(
        &request.api_allow_codes,
        "API allow codes",
        MAX_CATALOG_SELECTIONS,
        MAX_CATALOG_CODE_BYTES,
    )?;
    let api_deny_codes = normalize_catalog_codes(
        &request.api_deny_codes,
        "API deny codes",
        MAX_CATALOG_SELECTIONS,
        MAX_CATALOG_CODE_BYTES,
    )?;
    let denied = api_deny_codes.iter().collect::<HashSet<_>>();
    if api_allow_codes.iter().any(|code| denied.contains(code)) {
        return Err(AppError::BadRequest(
            "API code cannot be both allowed and denied".to_string(),
        ));
    }
    let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;

    Ok(ValidatedRoleSave {
        id,
        name,
        code,
        description,
        group_id,
        status: request.status.unwrap_or(true),
        feature_codes,
        api_allow_codes,
        api_deny_codes,
        op_token,
    })
}

fn validate_user_group_save_request(
    request: UserGroupSaveRequest,
) -> Result<ValidatedUserGroupSave, AppError> {
    let id = match request.id {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(normalize_identifier(
            &value,
            "group id",
            MAX_USER_GROUP_ID_BYTES,
        )?),
        None => None,
    };
    let name =
        normalize_required_single_line(&request.name, "group name", MAX_USER_GROUP_NAME_BYTES)?;
    let code = match request.code {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(normalize_identifier(
            &value,
            "group code",
            MAX_USER_GROUP_CODE_BYTES,
        )?),
        None => None,
    };
    let parent_id = match request.parent_id {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(normalize_identifier(
            &value,
            "group id",
            MAX_USER_GROUP_ID_BYTES,
        )?),
        None => None,
    };
    let remark = match request.remark {
        Some(ref value) if value.trim().is_empty() => None,
        Some(ref value) => Some(normalize_optional_multiline(
            value,
            "group remark",
            MAX_USER_GROUP_REMARK_BYTES,
        )?),
        None => None,
    };
    // Sort order is a non-negative display weight; reject negatives and clamp source range.
    let sort_order = match request.sort_order {
        Some(value) if value < 0 => {
            return Err(AppError::BadRequest(
                "group sort order must not be negative".to_string(),
            ));
        }
        Some(value) => value,
        None => 0,
    };
    let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;

    Ok(ValidatedUserGroupSave {
        id,
        name,
        code,
        parent_id,
        remark,
        sort_order,
        status: request.status.unwrap_or(true),
        op_token,
    })
}

/// Builds a user group materialized path as `<parent_path>/<code>` (root groups are `/<code>`).
/// Mirrors the seed convention in `scripts/sql/seed.postgres.sql`.
fn build_group_path(parent_path: Option<&str>, code: &str) -> String {
    match parent_path {
        Some(parent_path) => format!("{parent_path}/{code}"),
        None => format!("/{code}"),
    }
}

/// Returns true when `candidate_path` is the same node as, or a descendant of, `ancestor_path`.
/// Used to block reparenting a group under itself or its own subtree.
fn is_descendant_path(candidate_path: &str, ancestor_path: &str) -> bool {
    candidate_path == ancestor_path || candidate_path.starts_with(&format!("{ancestor_path}/"))
}

fn validate_invitation_create_request(
    request: InvitationCreateRequest,
) -> Result<ValidatedInvitationCreate, AppError> {
    let name = normalize_required_single_line(
        &request.name,
        "invitation name",
        MAX_INVITATION_NAME_BYTES,
    )?;
    let description = if request.description.trim().is_empty() {
        None
    } else {
        Some(normalize_optional_multiline(
            &request.description,
            "invitation description",
            MAX_INVITATION_DESCRIPTION_BYTES,
        )?)
    };
    let target_group_id = normalize_identifier(
        &request.target_group_id,
        "group id",
        MAX_USER_GROUP_ID_BYTES,
    )?;
    if request.usage_limit < 1 || request.usage_limit > MAX_INVITATION_USAGE_LIMIT {
        return Err(AppError::BadRequest(
            "invitation usage limit is out of range".to_string(),
        ));
    }
    if request
        .expires_at
        .is_none_or(|expiry| expiry <= now_epoch_millis())
    {
        return Err(AppError::BadRequest(
            "邀请到期时间必须晚于当前时间".to_string(),
        ));
    }
    if request.role_ids.len() > MAX_INVITATION_ROLE_SELECTIONS {
        return Err(AppError::BadRequest(
            "too many roles selected for invitation".to_string(),
        ));
    }
    // Normalize and de-duplicate role ids while preserving a deterministic order.
    let mut seen = HashSet::new();
    let mut role_ids = Vec::new();
    for role_id in &request.role_ids {
        let normalized = normalize_identifier(role_id, "role id", MAX_ROLE_ID_BYTES)?;
        if seen.insert(normalized.clone()) {
            role_ids.push(normalized);
        }
    }
    let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;

    Ok(ValidatedInvitationCreate {
        default_scope: request.default_scope,
        name,
        description,
        target_group_id,
        usage_limit: request.usage_limit,
        expires_at: request.expires_at,
        role_ids,
        op_token,
    })
}

fn validate_user_save_request(request: UserSaveRequest) -> Result<ValidatedUserSave, AppError> {
    let id = match request.id {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(normalize_identifier(&value, "user id", MAX_USER_ID_BYTES)?),
        None => None,
    };
    let username =
        normalize_required_single_line(&request.username, "username", MAX_USERNAME_BYTES)?;
    // Password is optional on update, required on create; enforce strength only when present.
    let password = match request.password {
        Some(ref value) if value.is_empty() => None,
        Some(value) => {
            validate_password_strength(&value)?;
            Some(value)
        }
        None => None,
    };
    if id.is_none() && password.is_none() {
        return Err(AppError::BadRequest(
            "password is required for a new user".to_string(),
        ));
    }
    let email = match request.email {
        Some(ref value) if value.trim().is_empty() => None,
        Some(ref value) => Some(normalize_required_single_line(
            value,
            "email",
            MAX_USER_EMAIL_BYTES,
        )?),
        None => None,
    };
    let phone = match request.phone {
        Some(ref value) if value.trim().is_empty() => None,
        Some(ref value) => Some(normalize_required_single_line(
            value,
            "phone",
            MAX_USER_PHONE_BYTES,
        )?),
        None => None,
    };
    let group_id = match request.group_id {
        Some(ref value) if value.trim().is_empty() => None,
        Some(ref value) => Some(normalize_identifier(
            value,
            "group id",
            MAX_USER_GROUP_ID_BYTES,
        )?),
        None => None,
    };
    let role_ids = normalize_catalog_codes(
        &request.role_ids.unwrap_or_default(),
        "role ids",
        MAX_USER_ROLE_SELECTIONS,
        MAX_ROLE_ID_BYTES,
    )?;
    let resource_ids = normalize_catalog_codes(
        &request.resource_ids.unwrap_or_default(),
        "resource ids",
        MAX_USER_RESOURCE_SELECTIONS,
        MAX_USER_RESOURCE_ID_BYTES,
    )?;
    let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;

    Ok(ValidatedUserSave {
        id,
        username,
        password,
        email,
        phone,
        group_id,
        status: request.status.unwrap_or(true),
        role_ids,
        resource_ids,
        op_token,
    })
}

/// Validates an admin-supplied invitation status against the allowed lifecycle transitions.
fn normalize_invitation_status(status: &str) -> Result<&'static str, AppError> {
    match status.trim() {
        INVITATION_STATUS_ACTIVE => Ok(INVITATION_STATUS_ACTIVE),
        INVITATION_STATUS_INACTIVE => Ok(INVITATION_STATUS_INACTIVE),
        INVITATION_STATUS_REVOKED => Ok(INVITATION_STATUS_REVOKED),
        _ => Err(AppError::BadRequest(
            "invalid invitation status".to_string(),
        )),
    }
}

/// Maps an invitation record projection to its API view. Shared by list and create paths.
fn invitation_record_to_view(record: crate::domain::iam::InvitationRecord) -> InvitationRowView {
    InvitationRowView {
        default_scope: record.default_scope,
        id: record.id,
        name: record.name,
        description: record.description.unwrap_or_default(),
        target_group_id: record.target_group_id,
        target_group_name: record.target_group_name.unwrap_or_default(),
        status: record.status,
        usage_limit: record.usage_limit,
        usage_count: record.usage_count,
        expires_at: record.expires_at,
        created_at: record.created_at,
        created_by_user_id: record.created_by_user_id,
        created_by_username: record.created_by_username.unwrap_or_default(),
        role_names: split_csv(record.role_names_csv),
    }
}

async fn generate_role_code(
    repository: &IamRepository,
    transaction: &mut Transaction<'_, Postgres>,
    role_name: &str,
) -> Result<String, AppError> {
    let segment = normalize_role_code_segment(role_name);
    let base = if segment.is_empty() {
        "ROLE".to_string()
    } else {
        format!("ROLE-{segment}")
    };
    let base = base.chars().take(40).collect::<String>();

    for _ in 0..ROLE_CODE_GENERATION_ATTEMPTS {
        let suffix = Uuid::new_v4()
            .simple()
            .to_string()
            .chars()
            .take(8)
            .collect::<String>()
            .to_ascii_uppercase();
        let candidate = format!("{base}-{suffix}");
        if repository
            .role_code_owner_for_update(transaction, &candidate)
            .await?
            .is_none()
        {
            return Ok(candidate);
        }
    }
    Err(AppError::Internal)
}

async fn generate_user_group_code(
    repository: &IamRepository,
    transaction: &mut Transaction<'_, Postgres>,
    group_name: &str,
) -> Result<String, AppError> {
    let segment = normalize_role_code_segment(group_name);
    let base = if segment.is_empty() {
        "GRP".to_string()
    } else {
        format!("GRP-{segment}")
    };
    for _ in 0..ROLE_CODE_GENERATION_ATTEMPTS {
        let suffix = Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase();
        let candidate = format!("{base}-{suffix}");
        if repository
            .user_group_code_owner_for_update(transaction, &candidate)
            .await?
            .is_none()
        {
            return Ok(candidate);
        }
    }
    Err(AppError::Internal)
}

fn normalize_role_code_segment(value: &str) -> String {
    let mut normalized = String::new();
    let mut pending_separator = false;
    for character in value.chars() {
        if character.is_ascii_alphanumeric() {
            if pending_separator && !normalized.is_empty() {
                normalized.push('-');
            }
            normalized.push(character.to_ascii_uppercase());
            pending_separator = false;
        } else if !normalized.is_empty() {
            pending_separator = true;
        }
        if normalized.len() >= 28 {
            break;
        }
    }
    normalized.trim_matches('-').to_string()
}

fn role_credential_advances(users: Vec<(String, i64)>) -> Vec<CredentialAdvance> {
    users
        .into_iter()
        .map(|(principal_id, current_version)| CredentialAdvance {
            principal_id,
            current_version,
        })
        .collect()
}

fn compile_role_authorization(
    requested_feature_codes: &[String],
    api_allow_codes: &[String],
    api_deny_codes: &[String],
    feature_records: &[FeatureCatalogRecord],
    dependency_records: &[FeatureDependencyRecord],
    api_link_records: &[FeatureApiLinkRecord],
) -> Result<CompiledRoleAuthorization, AppError> {
    if feature_records.is_empty() {
        return Err(AppError::Config(
            "IAM feature catalog is empty; run the manual seed script".to_string(),
        ));
    }

    let mut feature_map = HashMap::with_capacity(feature_records.len());
    for feature in feature_records {
        if feature_map
            .insert(feature.feature_key.as_str(), feature)
            .is_some()
        {
            return Err(AppError::Config(
                "IAM feature catalog contains duplicate keys".to_string(),
            ));
        }
    }
    for feature in feature_records {
        if let Some(parent_key) = feature.parent_key.as_deref().filter(|key| !key.is_empty())
            && !feature_map.contains_key(parent_key)
        {
            return Err(AppError::Config(
                "IAM feature catalog contains an unknown parent".to_string(),
            ));
        }
    }

    let mut dependencies: HashMap<&str, Vec<&str>> = HashMap::new();
    for dependency in dependency_records {
        if !feature_map.contains_key(dependency.feature_key.as_str())
            || !feature_map.contains_key(dependency.depends_on_key.as_str())
        {
            return Err(AppError::Config(
                "IAM feature dependency references an unknown feature".to_string(),
            ));
        }
        dependencies
            .entry(dependency.feature_key.as_str())
            .or_default()
            .push(dependency.depends_on_key.as_str());
    }

    let known_api_codes = API_ENDPOINTS
        .iter()
        .filter(|endpoint| endpoint.access == ApiAccess::Permission && !is_retired(endpoint.code))
        .map(|endpoint| endpoint.code)
        .collect::<HashSet<_>>();
    for api_code in api_allow_codes.iter().chain(api_deny_codes) {
        if !known_api_codes.contains(api_code.as_str()) {
            return Err(AppError::BadRequest(
                "invalid API authorization code".to_string(),
            ));
        }
    }

    let mut api_links: HashMap<&str, Vec<&str>> = HashMap::new();
    for link in api_link_records {
        if !feature_map.contains_key(link.feature_key.as_str())
            || !known_api_codes.contains(link.api_code.as_str())
        {
            return Err(AppError::Config(
                "IAM feature API link references an unknown catalog entry".to_string(),
            ));
        }
        api_links
            .entry(link.feature_key.as_str())
            .or_default()
            .push(link.api_code.as_str());
    }

    let mut queue = VecDeque::with_capacity(requested_feature_codes.len());
    for feature_code in requested_feature_codes {
        if !feature_map.contains_key(feature_code.as_str()) {
            return Err(AppError::BadRequest(
                "invalid feature authorization code".to_string(),
            ));
        }
        queue.push_back(feature_code.as_str());
    }
    let mut effective_features = HashSet::with_capacity(feature_records.len());
    while let Some(feature_code) = queue.pop_front() {
        if !effective_features.insert(feature_code) {
            continue;
        }
        let feature = feature_map
            .get(feature_code)
            .ok_or_else(|| AppError::Config("IAM feature catalog is inconsistent".to_string()))?;
        if let Some(parent_key) = feature.parent_key.as_deref().filter(|key| !key.is_empty()) {
            queue.push_back(parent_key);
        }
        for dependency in dependencies.get(feature_code).into_iter().flatten() {
            queue.push_back(dependency);
        }
    }

    let mut ordered_features = feature_records
        .iter()
        .filter(|feature| effective_features.contains(feature.feature_key.as_str()))
        .collect::<Vec<_>>();
    ordered_features.sort_by(|left, right| {
        left.sort_order
            .cmp(&right.sort_order)
            .then_with(|| left.feature_key.cmp(&right.feature_key))
    });
    let feature_codes = ordered_features
        .iter()
        .map(|feature| feature.feature_key.clone())
        .collect::<Vec<_>>();

    let mut effective_api_codes = BTreeSet::new();
    for feature_code in &feature_codes {
        for api_code in api_links.get(feature_code.as_str()).into_iter().flatten() {
            effective_api_codes.insert((*api_code).to_string());
        }
    }
    effective_api_codes.extend(api_allow_codes.iter().cloned());
    for api_code in api_deny_codes {
        effective_api_codes.remove(api_code);
    }

    Ok(CompiledRoleAuthorization {
        feature_codes,
        effective_api_codes: effective_api_codes.into_iter().collect(),
    })
}

/// Builds a stable parent-child department tree from flat group records.
///
/// Contract:
/// - Orphan records are promoted to the root level instead of being dropped.
/// - Sibling order follows the repository query order.
/// - Complexity: O(n) time and O(n) space.
pub(crate) fn build_department_tree(records: Vec<DepartmentRecord>) -> Vec<DepartmentNodeView> {
    let known_ids = records
        .iter()
        .map(|record| record.id.clone())
        .collect::<std::collections::HashSet<_>>();
    let mut children_by_parent: HashMap<String, Vec<DepartmentRecord>> = HashMap::new();

    for record in records {
        let parent_key = record.parent_key();
        let effective_parent = if parent_key.is_empty() || !known_ids.contains(&parent_key) {
            String::new()
        } else {
            parent_key
        };
        children_by_parent
            .entry(effective_parent)
            .or_default()
            .push(record);
    }

    build_department_children("", &mut children_by_parent)
}

fn build_department_children(
    parent_id: &str,
    children_by_parent: &mut HashMap<String, Vec<DepartmentRecord>>,
) -> Vec<DepartmentNodeView> {
    children_by_parent
        .remove(parent_id)
        .unwrap_or_default()
        .into_iter()
        .map(|record| {
            let children = build_department_children(&record.id, children_by_parent);
            record.into_view(children)
        })
        .collect()
}

fn validate_id(value: &str, field: &str) -> Result<String, AppError> {
    let field: &'static str = match field {
        "group id" => "group id",
        "role id" => "role id",
        "user id" => "user id",
        _ => "identifier",
    };
    normalize_identifier(value, field, 128)
}

fn split_csv(value: Option<String>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToString::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_age_uses_exact_deadline_and_rounds_warning_up() {
        use crate::password_policy::PasswordPolicy;
        let policy = PasswordPolicy {
            expiry_days: 2,
            warning_days: 1,
            ..Default::default()
        };
        assert_eq!(policy.expiry_status(100, 100), (false, None));
        assert_eq!(policy.expiry_status(100, 86_400_100), (false, Some(1)));
        assert_eq!(policy.expiry_status(100, 172_800_100), (true, None));
        assert_eq!(
            PasswordPolicy::default().expiry_status(0, i64::MAX),
            (false, None)
        );
    }

    fn department_record(id: &str, parent_id: Option<&str>, sort_order: i32) -> DepartmentRecord {
        DepartmentRecord {
            created_at: None,
            created_by_username: None,
            super_admin: None,
            id: id.to_string(),
            name: id.to_string(),
            code: id.to_string(),
            parent_id: parent_id.map(ToString::to_string),
            parent_name: None,
            path: format!("/{id}"),
            depth: if parent_id.is_some() { 1 } else { 0 },
            sort_order,
            status: true,
            remark: None,
            system_builtin: false,
            editable: true,
            deletable: true,
            member_count: 0,
            role_count: 0,
            can_read_detail: false,
            can_read_members: false,
            can_create_child: false,
        }
    }

    #[test]
    fn builds_department_tree_with_orphan_promoted_to_root() {
        let tree = build_department_tree(vec![
            department_record("root", None, 0),
            department_record("child", Some("root"), 0),
            department_record("orphan", Some("missing"), 0),
        ]);

        assert_eq!(tree.len(), 2);
        assert_eq!(tree[0].id, "root");
        assert_eq!(tree[0].children[0].id, "child");
        assert_eq!(tree[1].id, "orphan");
    }

    #[test]
    fn built_in_department_view_is_always_read_only() {
        let mut record = department_record("system", None, 0);
        record.system_builtin = true;

        let view = record.into_view(Vec::new());

        assert!(view.system_builtin);
        assert!(!view.editable);
        assert!(!view.deletable);
    }

    #[test]
    fn rejects_invalid_ids() {
        assert!(validate_id("../etc/passwd", "id").is_err());
        assert!(validate_id("valid-id_1", "id").is_ok());
    }

    #[test]
    fn builds_group_path_from_parent_or_root() {
        assert_eq!(build_group_path(None, "ops"), "/ops");
        assert_eq!(build_group_path(Some("/ops"), "net"), "/ops/net");
    }

    #[test]
    fn detects_descendant_path_for_reparent_guard() {
        // A node is its own descendant for the guard's purpose (cannot parent under itself).
        assert!(is_descendant_path("/ops", "/ops"));
        assert!(is_descendant_path("/ops/net", "/ops"));
        // A sibling or unrelated branch is not a descendant.
        assert!(!is_descendant_path("/ops-archive", "/ops"));
        assert!(!is_descendant_path("/hr", "/ops"));
    }

    #[test]
    fn user_group_save_request_rejects_negative_sort_order() {
        let request = UserGroupSaveRequest {
            id: None,
            name: "运维组".to_string(),
            code: Some("ops".to_string()),
            parent_id: None,
            remark: None,
            sort_order: Some(-1),
            status: None,
            op_token: "token-value".to_string(),
        };

        assert!(validate_user_group_save_request(request).is_err());
    }

    #[test]
    fn user_group_save_request_normalizes_blank_optionals() {
        let request = UserGroupSaveRequest {
            id: Some("   ".to_string()),
            name: "运维组".to_string(),
            code: Some("   ".to_string()),
            parent_id: Some("   ".to_string()),
            remark: Some("   ".to_string()),
            sort_order: None,
            status: None,
            op_token: "token-value".to_string(),
        };

        let validated = validate_user_group_save_request(request).expect("valid request");
        assert_eq!(validated.id, None);
        assert_eq!(validated.parent_id, None);
        assert_eq!(validated.code, None);
        assert_eq!(validated.remark, None);
        assert_eq!(validated.sort_order, 0);
        assert!(validated.status);
    }

    fn feature_record(
        key: &str,
        parent_key: Option<&str>,
        sort_order: i32,
    ) -> FeatureCatalogRecord {
        FeatureCatalogRecord {
            feature_key: key.to_string(),
            parent_key: parent_key.map(ToString::to_string),
            sort_order,
        }
    }

    #[test]
    fn compiles_feature_parent_closure_and_api_overrides() {
        let features = vec![
            feature_record("feature.usage-management", None, 10),
            feature_record(
                "feature.usage-management.role-management.view",
                Some("feature.usage-management"),
                20,
            ),
        ];
        let links = vec![
            FeatureApiLinkRecord {
                feature_key: "feature.usage-management".to_string(),
                api_code: "GET:/api/v1/usage/roles".to_string(),
            },
            FeatureApiLinkRecord {
                feature_key: "feature.usage-management.role-management.view".to_string(),
                api_code: "GET:/api/v1/usage/roles/{id}".to_string(),
            },
        ];

        let compiled = compile_role_authorization(
            &["feature.usage-management.role-management.view".to_string()],
            &["DELETE:/api/v1/usage/roles/{id}".to_string()],
            &["GET:/api/v1/usage/roles/{id}".to_string()],
            &features,
            &[],
            &links,
        )
        .unwrap();

        assert_eq!(
            compiled.feature_codes,
            vec![
                "feature.usage-management",
                "feature.usage-management.role-management.view"
            ]
        );
        assert_eq!(
            compiled.effective_api_codes,
            vec!["DELETE:/api/v1/usage/roles/{id}", "GET:/api/v1/usage/roles"]
        );
    }

    #[test]
    fn rejects_unknown_feature_and_conflicting_api_override() {
        let features = vec![feature_record("feature.usage-management", None, 10)];
        assert!(
            compile_role_authorization(
                &["feature.unknown".to_string()],
                &[],
                &[],
                &features,
                &[],
                &[],
            )
            .is_err()
        );

        let request = RoleSaveRequest {
            id: None,
            name: "Operator".to_string(),
            code: "operator".to_string(),
            description: String::new(),
            group_id: "grp-operators".to_string(),
            status: Some(true),
            feature_codes: vec![],
            api_allow_codes: vec!["POST:/api/v1/usage/roles".to_string()],
            api_deny_codes: vec!["POST:/api/v1/usage/roles".to_string()],
            op_token: "safe-token".to_string(),
        };
        assert!(validate_role_save_request(request).is_err());
    }

    #[test]
    fn user_save_request_requires_password_on_create() {
        let create = UserSaveRequest {
            id: None,
            username: "operator".to_string(),
            password: None,
            email: None,
            phone: None,
            group_id: None,
            status: None,
            role_ids: None,
            resource_ids: None,
            op_token: "token-value".to_string(),
        };
        assert!(validate_user_save_request(create).is_err());

        let update = UserSaveRequest {
            id: Some("user-1".to_string()),
            username: "operator".to_string(),
            password: None,
            email: Some("  ".to_string()),
            phone: None,
            group_id: Some("  ".to_string()),
            status: None,
            role_ids: None,
            resource_ids: None,
            op_token: "token-value".to_string(),
        };
        let validated = validate_user_save_request(update).expect("valid update");
        assert_eq!(validated.email, None);
        assert_eq!(validated.group_id, None);
        assert!(validated.password.is_none());
        assert!(validated.status);
    }

    #[test]
    fn user_save_request_rejects_weak_password() {
        let request = UserSaveRequest {
            id: None,
            username: "operator".to_string(),
            password: Some("short".to_string()),
            email: None,
            phone: None,
            group_id: None,
            status: None,
            role_ids: None,
            resource_ids: None,
            op_token: "token-value".to_string(),
        };
        assert!(validate_user_save_request(request).is_err());
    }

    #[test]
    fn user_save_request_rejects_unknown_json_fields() {
        let request = serde_json::json!({
            "username": "operator",
            "password": "Passw0rd",
            "opToken": "safe-token",
            "unexpected": true
        });
        assert!(serde_json::from_value::<UserSaveRequest>(request).is_err());
    }

    #[test]
    fn invitation_status_accepts_known_and_rejects_unknown() {
        assert_eq!(normalize_invitation_status(" active ").unwrap(), "active");
        assert_eq!(normalize_invitation_status("inactive").unwrap(), "inactive");
        assert_eq!(normalize_invitation_status("revoked").unwrap(), "revoked");
        assert!(normalize_invitation_status("deleted").is_err());
    }

    #[test]
    fn invitation_create_accepts_default_and_deduplicates_explicit_roles() {
        let request = InvitationCreateRequest {
            default_scope: Default::default(),
            name: "Onboarding".to_string(),
            description: String::new(),
            target_group_id: "grp-operators".to_string(),
            usage_limit: 1,
            expires_at: Some(i64::MAX),
            role_ids: vec![],
            op_token: "safe-token".to_string(),
        };
        assert!(
            validate_invitation_create_request(request)
                .unwrap()
                .role_ids
                .is_empty()
        );

        let request = InvitationCreateRequest {
            default_scope: Default::default(),
            name: "Onboarding".to_string(),
            description: String::new(),
            target_group_id: "grp-operators".to_string(),
            usage_limit: 1,
            expires_at: Some(i64::MAX),
            role_ids: vec!["role-operator".to_string(), "role-operator".to_string()],
            op_token: "safe-token".to_string(),
        };
        let validated = validate_invitation_create_request(request).expect("valid role selection");
        assert_eq!(validated.role_ids, vec!["role-operator"]);
    }

    #[test]
    fn role_request_rejects_unknown_json_fields() {
        let request = serde_json::json!({
            "name": "Operator",
            "code": "operator",
            "groupId": "grp-operators",
            "featureCodes": [],
            "apiAllowCodes": [],
            "apiDenyCodes": [],
            "opToken": "safe-token",
            "unexpected": true
        });
        assert!(serde_json::from_value::<RoleSaveRequest>(request).is_err());
    }

    #[test]
    fn manual_catalog_seed_matches_runtime_and_frontend_catalogs() {
        let seed = include_str!("../../../scripts/sql/seed.iam-catalog.postgres.sql");
        let frontend_permissions = include_str!("../../../Web/src/security/iam-permissions.ts");
        let known_api_codes = API_ENDPOINTS
            .iter()
            .filter(|endpoint| endpoint.access == ApiAccess::Permission)
            .map(|endpoint| endpoint.code)
            .collect::<HashSet<_>>();

        for api_code in &known_api_codes {
            assert!(
                seed.contains(api_code),
                "catalog seed is missing {api_code}"
            );
        }
        for token in seed.split('\'') {
            if token.contains(":/api/v1/") {
                assert!(
                    known_api_codes.contains(token),
                    "catalog seed contains unknown API code {token}"
                );
            }
        }

        // 退役端点保留目录登记供旧客户端识别，但映射到任一功能都会阻断整份角色授权编译。
        let linked_codes = seed
            .split(';')
            .filter_map(|statement| statement.split_once("INSERT INTO iam_feature_api_links"))
            .flat_map(|(_, values)| values.split('\''))
            .filter(|value| value.contains(":/api/v1/"))
            .collect::<HashSet<_>>();
        assert!(!linked_codes.is_empty(), "seed 中缺少功能接口映射");
        for code in linked_codes {
            assert!(!is_retired(code), "功能仍映射到退役接口 {code}");
        }

        let feature_codes = frontend_permissions
            .lines()
            .filter_map(|line| line.split(['"', '\'']).nth(1))
            .filter(|value| value.starts_with("feature."))
            .collect::<Vec<_>>();
        assert!(!feature_codes.is_empty());
        for feature_code in feature_codes {
            assert!(
                seed.contains(feature_code),
                "catalog seed is missing frontend feature {feature_code}"
            );
        }
    }
}
