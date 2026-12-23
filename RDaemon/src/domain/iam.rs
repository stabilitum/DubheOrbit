use serde::{Deserialize, Serialize};

/// Invitation-code lifecycle statuses persisted in `iam_invitation_codes.status`.
/// Single source of truth shared by invitation creation and registration consume.
pub const INVITATION_STATUS_ACTIVE: &str = "active";

#[derive(Debug, Clone)]
pub struct AuthorizedPrincipal {
    pub avatar: Option<String>,
    pub shadow_id: Option<uuid::Uuid>,
    pub login_ip: Option<String>,
    pub login_time: i64,
    pub lock_password_set: bool,
    pub screen_lock_id: Option<String>,
    pub session_expires_at: i64,
    pub session_epoch: i64,
    pub authz_version: i64,
    pub pwd_expired: bool,
    pub pwd_warning_days: Option<u32>,
    pub session_id: String,
    pub tenant_id: Option<uuid::Uuid>,
    pub user_id: String,
    pub username: String,
    pub bootstrap_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DepartmentNodeView {
    pub created_at: Option<i64>,
    pub created_by_username: Option<String>,
    pub super_admin: Option<String>,
    pub id: String,
    pub name: String,
    pub label: String,
    pub code: String,
    pub parent_id: String,
    pub parent_name: Option<String>,
    pub path: String,
    pub depth: i32,
    pub sort_order: i32,
    pub status: bool,
    pub remark: String,
    pub system_builtin: bool,
    pub editable: bool,
    pub deletable: bool,
    pub member_count: i64,
    pub role_count: i64,
    pub can_read_detail: bool,
    pub can_read_members: bool,
    pub can_create_child: bool,
    pub children: Vec<DepartmentNodeView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleSummaryView {
    pub data_scope: i32,
    pub id: String,
    pub name: String,
    pub code: String,
    pub description: String,
    pub group_id: String,
    pub group_name: String,
    pub can_read_detail: bool,
    pub status: bool,
    pub editable: bool,
    pub deletable: bool,
    pub assignable: bool,
    pub system_builtin: bool,
    pub feature_count: i64,
    pub api_count: i64,
    pub user_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleFeatureAccess {
    pub key: String,
    pub name: String,
    pub module: String,
    pub in_package: bool,
    pub role_granted: bool,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct RoleDetailView {
    pub data_scope: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_department_names: Option<Vec<String>>,
    pub id: String,
    pub name: String,
    pub code: String,
    pub description: String,
    pub group_id: String,
    pub group_name: String,
    pub status: bool,
    pub editable: bool,
    pub deletable: bool,
    pub assignable: bool,
    pub system_builtin: bool,
    pub feature_count: i64,
    pub api_count: i64,
    pub user_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub feature_access: Option<sqlx::types::Json<Vec<RoleFeatureAccess>>>,
    pub grant_revision: Option<i64>,
    pub delegable_feature_codes: Vec<String>,
    pub feature_codes: Vec<String>,
    pub api_allow_codes: Vec<String>,
    pub api_deny_codes: Vec<String>,
    pub effective_feature_codes: Vec<String>,
    pub effective_api_codes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleSaveRequest {
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub description: String,
    pub group_id: String,
    pub status: Option<bool>,
    pub feature_codes: Vec<String>,
    pub api_allow_codes: Vec<String>,
    pub api_deny_codes: Vec<String>,
    pub op_token: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleDeleteRequest {
    pub op_token: String,
}

/// Create/update request for a user group, mirroring the frontend `DepartmentSavePayload`
/// contract. Unknown fields are rejected. An absent or blank `id` means create; a present `id`
/// means update. `parent_id` blank/absent means a root group.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserGroupSaveRequest {
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub remark: Option<String>,
    #[serde(default)]
    pub sort_order: Option<i32>,
    #[serde(default)]
    pub status: Option<bool>,
    pub op_token: String,
}

/// 普通租户可分配的成员范围。全租户范围由系统角色推导。
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemberScope {
    #[default]
    #[serde(rename = "SELF")]
    Personal,
    Dept,
    DeptSubtree,
}

impl MemberScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "SELF",
            Self::Dept => "DEPT",
            Self::DeptSubtree => "DEPT_SUBTREE",
        }
    }
}

/// Invitation-code creation request (permission + op-token), mirroring the frontend
/// `InvitationSavePayload`. The plaintext code is generated server-side and returned once.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InvitationCreateRequest {
    #[serde(default)]
    pub default_scope: MemberScope,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub target_group_id: String,
    pub usage_limit: i32,
    #[serde(default)]
    pub expires_at: Option<i64>,
    pub role_ids: Vec<String>,
    pub op_token: String,
}

/// Result of invitation creation: the one-time plaintext code plus the persisted row view.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvitationCreateResultView {
    pub plain_code: String,
    pub invitation: InvitationRowView,
}

/// Admin user create/update request, mirroring the frontend `UserSavePayload`. Unknown fields
/// are rejected. An absent/blank `id` means create; a present `id` means update. For a
/// bootstrap-admin target the API layer ignores group/roles/resources/status/email/phone and only
/// applies username (and password when supplied).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserSaveRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub status: Option<bool>,
    #[serde(default)]
    pub role_ids: Option<Vec<String>>,
    #[serde(default)]
    pub resource_ids: Option<Vec<String>>,
    pub op_token: String,
}

/// User status toggle request, mirroring the frontend `updateUserStatusApi` body.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserStatusUpdateRequest {
    pub status: bool,
    pub op_token: String,
}

/// Batch user deletion request, mirroring the frontend `batchDeleteUsersApi` body.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserBatchDeleteRequest {
    pub ids: Vec<String>,
    pub op_token: String,
}

/// Invitation status update request, mirroring the frontend `updateInvitationStatusApi` body.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InvitationStatusUpdateRequest {
    pub status: String,
    pub op_token: String,
}

/// One-time password reset result, mirroring the frontend `resetUserPasswordApi` response.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetPasswordResultView {
    pub username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// Batch deletion summary, mirroring the frontend `batchDeleteUsersApi` response.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchDeleteResultView {
    pub deleted: i64,
    pub message: String,
}

/// Public self-registration request, mirroring the frontend `RegisterRequestData`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterRequest {
    pub invitation_code: String,
    pub username: String,
    pub password: String,
    pub confirm_password: String,
    pub code: String,
    #[serde(default)]
    pub captcha_id: Option<String>,
}

/// Result of a successful registration, mirroring the frontend `RegisterResponseData`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterResultView {
    pub tenant_code: String,
}

/// Username-availability probe result for the registration form.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckUsernameView {
    pub exists: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IamMutationResultView {
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserRoleRefView {
    pub id: String,
    pub code: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserRowView {
    pub id: String,
    pub username: String,
    pub email: String,
    pub phone: String,
    pub avatar: String,
    pub status: bool,
    pub bootstrap_admin: bool,
    pub group_id: String,
    pub group_name: String,
    pub role_ids: Vec<String>,
    pub roles: Vec<UserRoleRefView>,
    pub role_names: Vec<String>,
    pub resource_ids: Vec<String>,
    pub create_time: i64,
    pub invitation_code_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvitationRowView {
    pub default_scope: String,
    pub id: String,
    pub name: String,
    pub description: String,
    pub target_group_id: String,
    pub target_group_name: String,
    pub status: String,
    pub usage_limit: i32,
    pub usage_count: i32,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub created_by_user_id: String,
    pub created_by_username: String,
    pub role_names: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CurrentUserView {
    pub shadow_id: Option<uuid::Uuid>,
    pub screen_lock_id: Option<String>,
    pub login_ip: Option<String>,
    pub login_time: String,
    pub pwd_expired: bool,
    pub pwd_warning_days: Option<u32>,
    pub tenant_code: String,
    pub nickname: Option<String>,
    pub session_id: String,
    pub id: String,
    pub username: String,
    pub roles: Vec<String>,
    pub role_names: Vec<String>,
    pub permissions: Vec<String>,
    pub resource_ids: Vec<String>,
    pub authz_version: i64,
    pub remote_protocols: Vec<String>,
    pub remote_device_types: Vec<String>,
    pub avatar: Option<String>,
    pub primary_group_id: String,
    pub primary_group_name: String,
    pub bootstrap_admin: bool,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct IamUserRecord {
    pub id: String,
    pub username: String,
    pub avatar: Option<String>,
    pub status: bool,
    pub bootstrap_admin: bool,
    pub authz_version: i64,
}

impl IamUserRecord {
    pub fn is_enabled(&self) -> bool {
        self.status
    }

    pub fn is_bootstrap_admin(&self) -> bool {
        self.bootstrap_admin
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct PrincipalDirectory {
    pub tenant_code: String,
    pub nickname: Option<String>,
    pub roles: Vec<String>,
    pub role_names: Vec<String>,
    pub permissions: Vec<String>,
    pub primary_group_id: String,
    pub primary_group_name: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DepartmentRecord {
    #[sqlx(default)]
    pub created_at: Option<i64>,
    #[sqlx(default)]
    pub created_by_username: Option<String>,
    #[sqlx(default)]
    pub super_admin: Option<String>,
    pub id: String,
    pub name: String,
    pub code: String,
    pub parent_id: Option<String>,
    pub parent_name: Option<String>,
    pub path: String,
    pub depth: i32,
    pub sort_order: i32,
    pub status: bool,
    pub remark: Option<String>,
    pub system_builtin: bool,
    pub editable: bool,
    pub deletable: bool,
    pub member_count: i64,
    pub role_count: i64,
    #[sqlx(default)]
    pub can_read_detail: bool,
    #[sqlx(default)]
    pub can_read_members: bool,
    #[sqlx(default)]
    pub can_create_child: bool,
}

impl DepartmentRecord {
    pub fn parent_key(&self) -> String {
        self.parent_id.clone().unwrap_or_default()
    }

    pub fn into_view(self, children: Vec<DepartmentNodeView>) -> DepartmentNodeView {
        DepartmentNodeView {
            created_at: self.created_at,
            created_by_username: self.created_by_username,
            super_admin: self.super_admin,
            label: self.name.clone(),
            id: self.id,
            name: self.name,
            code: self.code,
            parent_id: self.parent_id.unwrap_or_default(),
            parent_name: self.parent_name,
            path: self.path,
            depth: self.depth,
            sort_order: self.sort_order,
            status: self.status,
            remark: self.remark.unwrap_or_default(),
            system_builtin: self.system_builtin,
            editable: !self.system_builtin && self.editable,
            deletable: !self.system_builtin && self.deletable,
            member_count: self.member_count,
            role_count: self.role_count,
            can_read_detail: self.can_read_detail,
            can_read_members: self.can_read_members,
            can_create_child: self.can_create_child,
            children,
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RoleSummaryRecord {
    pub data_scope: i32,
    pub id: String,
    pub name: String,
    pub code: String,
    pub description: Option<String>,
    pub group_id: String,
    pub group_name: Option<String>,
    pub can_read_detail: bool,
    pub status: bool,
    pub editable: bool,
    pub deletable: bool,
    pub assignable: bool,
    pub system_builtin: bool,
    pub feature_count: i64,
    pub api_count: i64,
    pub user_count: i64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RoleMutationRecord {
    pub id: String,
    pub system_builtin: bool,
    pub editable: bool,
    pub deletable: bool,
    pub assignable: bool,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RoleGroupRecord {
    pub id: String,
    pub name: String,
    pub allow_member_bind: bool,
}

/// Projection of a user group protected by a transaction-scoped advisory lock in write/delete guards.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserGroupMutationRecord {
    pub id: String,
    pub code: String,
    pub path: String,
    pub depth: i32,
    pub system_builtin: bool,
    pub editable: bool,
}

/// Projection of a user row protected by a transaction-scoped advisory lock in write/status/delete guards.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserMutationRecord {
    pub id: String,
    pub username: String,
    pub status: bool,
    pub bootstrap_admin: bool,
    pub authz_version: i64,
}

impl UserMutationRecord {
    pub fn is_bootstrap_admin(&self) -> bool {
        self.bootstrap_admin
    }
}

/// Projection of an invitation code protected by a transaction-scoped advisory lock in admin
/// status/delete guards.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct InvitationMutationRecord {
    pub id: String,
    pub status: String,
    pub usage_count: i32,
}

/// Projection of an invitation code protected by a transaction-scoped advisory lock in the
/// registration consume path.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct InvitationConsumeRecord {
    pub tenant_code: String,
    pub tenant_id: uuid::Uuid,
    pub id: String,
    pub target_group_id: String,
    pub status: String,
    pub usage_limit: i32,
    pub usage_count: i32,
    pub expires_at: Option<i64>,
}

impl RoleSummaryRecord {
    pub fn to_view(&self) -> RoleSummaryView {
        RoleSummaryView {
            data_scope: self.data_scope,
            id: self.id.clone(),
            name: self.name.clone(),
            code: self.code.clone(),
            description: self.description.clone().unwrap_or_default(),
            group_id: self.group_id.clone(),
            group_name: self.group_name.clone().unwrap_or_default(),
            can_read_detail: self.can_read_detail,
            status: self.status,
            editable: self.editable,
            deletable: self.deletable,
            assignable: self.assignable,
            system_builtin: self.system_builtin,
            feature_count: self.feature_count,
            api_count: self.api_count,
            user_count: self.user_count,
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FeatureCatalogRecord {
    pub feature_key: String,
    pub parent_key: Option<String>,
    pub sort_order: i32,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FeatureDependencyRecord {
    pub feature_key: String,
    pub depends_on_key: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FeatureApiLinkRecord {
    pub feature_key: String,
    pub api_code: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RoleOptionRecord {
    pub id: String,
    pub group_id: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserRowRecord {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub avatar: Option<String>,
    pub status: bool,
    pub bootstrap_admin: bool,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    pub create_time: i64,
    pub invitation_code_id: Option<String>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserRoleRefRecord {
    pub id: String,
    pub code: String,
    pub name: String,
}

impl From<UserRoleRefRecord> for UserRoleRefView {
    fn from(value: UserRoleRefRecord) -> Self {
        Self {
            id: value.id,
            code: value.code,
            name: value.name,
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct InvitationRecord {
    pub default_scope: String,
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub target_group_id: String,
    pub target_group_name: Option<String>,
    pub status: String,
    pub usage_limit: i32,
    pub usage_count: i32,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub created_by_user_id: String,
    pub created_by_username: Option<String>,
    pub role_names_csv: Option<String>,
}
