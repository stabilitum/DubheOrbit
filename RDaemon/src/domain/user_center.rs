//! 用户中心自助能力（资料查看/更新、改密）的 DTO 与持久化记录。
//!
//! 契约（FIX-02）：
//! - 请求 DTO 一律 `deny_unknown_fields`：字段名写错必须是显式 400，绝不能被静默忽略后当成默认值。
//! - 出参只含展示字段；op-token、密码与凭据版本绝不出现在响应或审计 detail 中。
//! - `createTime` 与前端 `UserInfo.createTime: string` 对齐，输出 RFC3339（UTC）。
//! - 写入路径与 `security/api_catalog.rs` 中 `/api/v1/user-center/info` 与
//!   `/api/v1/user-center/change-password` 与 `/api/v1/user-center/upload-avatar` 的登记一一对应，
//!   由 `verify:ci` 的 catalog ↔ 路由双向一致性断言守住。

use serde::{Deserialize, Serialize};

/// 用户中心资料视图（`GET /api/v1/user-center/info`）。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserCenterInfoView {
    pub id: String,
    pub username: String,
    pub nickname: Option<String>,
    pub default_tenant_code: Option<String>,
    pub current_package_name: Option<String>,
    pub emergency_reviewer: bool,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub avatar: Option<String>,
    pub roles: Vec<String>,
    pub create_time: String,
}

/// 自助资料更新请求（`POST /api/v1/user-center/info`）。
///
/// `email`/`phone` 只有显式 `null` 表示清空该字段；空串、全空白串与任何首尾空白一律 400
/// 拒绝（严格原始匹配，与前端 `isValidEmail`/`isValidPhone` 的必填判定逐字一致）。
/// `op_token` 必填且必须属于当前主会话。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateUserCenterInfoRequest {
    pub username: String,
    pub nickname: Option<String>,
    pub default_tenant_code: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    pub op_token: String,
}

/// 自助改密请求（`POST /api/v1/user-center/change-password`）。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangePasswordRequest {
    pub old_password: String,
    pub new_password: String,
    pub confirm_password: String,
    pub op_token: String,
}

/// 自助写操作回执。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserCenterMutationView {
    pub message: String,
}

/// 头像上传回执（`POST /api/v1/user-center/upload-avatar`，UPG-01 方案 A）。
///
/// 与前端 `UploadAvatarResponseData = { avatar: string, message: string }` 逐字对齐。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadAvatarView {
    pub avatar: String,
    pub message: String,
}

/// 头像对象引用行（`data.iam_users` 的三个新增列）。
///
/// 只承载**句柄**与**受保护 DEK**，绝不包含图片字节本身。
/// **不包含** `avatar`（对外 URL）：该列已由 [`UserCenterInfoView::avatar`] 暴露，
/// 读取路径不需要它，放进本结构会变成"从未读取的字段"而死代码。
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct AvatarObjectRow {
    pub avatar_operation_id: Option<uuid::Uuid>,
    pub avatar_wrapped_dek: Option<String>,
    pub avatar_mime: Option<String>,
}

/// 用户中心资料行。
///
/// 与 `IamUserRecord`（`domain/iam.rs`）不同：这里额外带 `email`/`phone`/`created_at`
/// （资料页需要），并保留 `status`/`authz_version`（改密与用户名变更要按版本推进凭据）。
/// 绝不包含任何密码/凭据材料——那些只存在于 IdentityExecutor。
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct UserCenterProfileRecord {
    pub id: String,
    pub username: String,
    pub nickname: Option<String>,
    pub default_tenant_code: Option<String>,
    pub current_package_name: Option<String>,
    pub emergency_reviewer: bool,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub avatar: Option<String>,
    pub created_at: i64,
    pub status: bool,
    pub authz_version: i64,
    pub roles: Vec<String>,
}
