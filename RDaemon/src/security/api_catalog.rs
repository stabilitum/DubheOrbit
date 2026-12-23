#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApiAccess {
    Public,
    Authenticated,
    Permission,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApiEndpoint {
    pub method: &'static str,
    pub path: &'static str,
    pub code: &'static str,
    pub module_code: &'static str,
    pub name: &'static str,
    pub access: ApiAccess,
    pub requires_op_token: bool,
}

macro_rules! endpoint {
    ($method:literal, $path:literal, $module_code:literal, $name:literal, $access:expr) => {
        ApiEndpoint {
            method: $method,
            path: $path,
            code: concat!($method, ":", $path),
            module_code: $module_code,
            name: $name,
            access: $access,
            requires_op_token: false,
        }
    };
    ($method:literal, $path:literal, $module_code:literal, $name:literal, $access:expr, op_token) => {
        ApiEndpoint {
            method: $method,
            path: $path,
            code: concat!($method, ":", $path),
            module_code: $module_code,
            name: $name,
            access: $access,
            requires_op_token: true,
        }
    };
}

pub const API_ENDPOINTS: &[ApiEndpoint] = &[
    endpoint!(
        "GET",
        "/api/v1/open/app/self",
        "system",
        "密钥查询本应用身份",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/open/app",
        "system",
        "签发个人应用密钥",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PATCH",
        "/api/v1/open/app/{id}/secret",
        "system",
        "轮换个人应用密钥",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/open/app/{id}/disable",
        "system",
        "停用个人应用密钥",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/open/app",
        "system",
        "查看个人应用列表",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/open/app/{id}",
        "system",
        "查看个人应用属性",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/dashboard/overview",
        "dashboard",
        "读取当前身份分析台",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/notices",
        "dashboard",
        "接收租户公告",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/notices/recipients",
        "dashboard",
        "查找本租户公告受众",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/notices/{id}",
        "dashboard",
        "阅读租户公告",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/notices",
        "dashboard",
        "发布租户公告",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/notices/{id}/read",
        "dashboard",
        "标记本人公告已读",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/packages",
        "system",
        "读取平台套餐目录",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/packages/features",
        "system",
        "读取可分配的租户功能",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/packages/{id}",
        "system",
        "读取平台套餐授权详情",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/packages",
        "system",
        "创建租户套餐",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PUT",
        "/api/v1/platform/packages/{id}",
        "system",
        "编辑自定义租户套餐",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/platform/packages/{id}",
        "system",
        "删除未绑定的自定义租户套餐",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants",
        "system",
        "开通租户",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/visit",
        "system",
        "签发限时租户授权",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/shadow",
        "system",
        "签发租户用户影子会话",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/shadow/events",
        "system",
        "记录影子会话操作",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "DELETE",
        "/api/v1/platform/shadow",
        "system",
        "退出影子会话",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/tenant-visit",
        "system",
        "读取本次登录的临时授权",
        ApiAccess::Permission
    ),
    endpoint!(
        "DELETE",
        "/api/v1/platform/tenant-visit/{id}",
        "system",
        "退出本次登录的临时授权",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/status",
        "system",
        "变更租户状态",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/tenant/customers",
        "system",
        "查看运营客户",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/tenant/customers/{id}/followups",
        "system",
        "查看客户跟进记录",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/tenant/customers/{id}/followups",
        "system",
        "添加客户跟进记录",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/tenant/customers/{id}/code-requests",
        "system",
        "提交运营客户改码申请",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/tenant/customers/{id}/package",
        "system",
        "查看运营客户可选套餐",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/tenant/customers/{id}/package",
        "system",
        "切换运营客户套餐",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/tenant/customers/{id}/transfer",
        "system",
        "转交运营客户",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/tenant/code-requests",
        "system",
        "查看本租户改码申请",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/tenant/code-requests",
        "system",
        "申请本租户改码",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/tenant/code-requests/{id}/withdraw",
        "system",
        "撤回本人的改码申请",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/code-requests",
        "system",
        "查看客户改码申请",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/code-requests/{id}/review",
        "system",
        "审批客户改码申请",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/tenants/{id}/departments/{department}/members",
        "system",
        "读取租户部门成员",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/tenants/{id}/iam/{kind}",
        "system",
        "读取客户用户或角色",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/iam/{kind}/{entry}",
        "system",
        "修改客户用户或角色",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/tenants/{id}/departments",
        "system",
        "读取租户部门目录",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/departments/{department}/children",
        "system",
        "创建租户子部门",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/departments/{department}/properties",
        "system",
        "编辑租户部门属性",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/departments/{department}/move",
        "system",
        "移动租户子部门",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/tenants/{id}/assignment",
        "system",
        "读取客户资产归属",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/remote/supervised-sessions",
        "remote",
        "监督本租户活动会话",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/remote/supervised-sessions/{id}/terminate",
        "remote",
        "终止本租户活动会话",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/cross-transfers/{id}/cancel",
        "assets",
        "撤回租户资产交接",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/cross-transfers",
        "assets",
        "查看租户资产交接",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/cross-transfers",
        "assets",
        "发起租户资产交接",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/cross-transfers/{id}/execute",
        "assets",
        "执行租户资产交接",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/cross-transfers",
        "assets",
        "查看本租户交接单",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/cross-transfers/{id}/review",
        "assets",
        "审批本租户交接单",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/operators",
        "system",
        "开通系统运营账号",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/assignment",
        "system",
        "变更客户资产归属",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/department-roots",
        "system",
        "创建租户顶级部门",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/name",
        "system",
        "修改公司名称",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/code",
        "system",
        "变更租户代码",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/platform/tenants/{id}/package",
        "system",
        "变更租户套餐",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/platform/tenants",
        "system",
        "读取平台租户目录",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/system/settings/database-connections/drivers",
        "system",
        "读取厂商驱动状态",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/system/settings/database-connections/drivers",
        "system",
        "离线导入厂商驱动",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/system/settings/database-connections",
        "system",
        "读取数据库连接策略",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/system/settings/database-connections",
        "system",
        "保存数据库连接策略",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/system/settings/device-probe-policy",
        "system",
        "读取设备探测协议策略",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/system/settings/device-probe-policy",
        "system",
        "保存设备探测协议策略",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/public/jwe-key",
        "public",
        "Read active JWE public key",
        ApiAccess::Public
    ),
    endpoint!(
        "GET",
        "/api/v1/public/runtime-ui-settings",
        "public",
        "Read runtime UI settings",
        ApiAccess::Public
    ),
    endpoint!(
        "GET",
        "/api/v1/public/assets/logo",
        "public",
        "Read system logo",
        ApiAccess::Public
    ),
    endpoint!(
        "GET",
        "/api/v1/system/runtime",
        "system",
        "Read runtime status",
        ApiAccess::Public
    ),
    endpoint!(
        "GET",
        "/api/v1/system/health",
        "system",
        "Read system health",
        ApiAccess::Public
    ),
    endpoint!(
        "GET",
        "/api/v1/auth/captcha",
        "auth",
        "Create login captcha",
        ApiAccess::Public
    ),
    endpoint!(
        "POST",
        "/api/v1/auth/login",
        "auth",
        "Login",
        ApiAccess::Public
    ),
    endpoint!(
        "GET",
        "/api/v1/auth/register-captcha",
        "auth",
        "Create registration captcha",
        ApiAccess::Public
    ),
    endpoint!(
        "GET",
        "/api/v1/auth/check-username",
        "auth",
        "Check username availability",
        ApiAccess::Public
    ),
    endpoint!(
        "POST",
        "/api/v1/auth/invitation-preview",
        "auth",
        "检查邀请链接有效性",
        ApiAccess::Public
    ),
    endpoint!(
        "POST",
        "/api/v1/auth/register",
        "auth",
        "Self-service registration",
        ApiAccess::Public
    ),
    endpoint!(
        "POST",
        "/api/v1/auth/logout",
        "auth",
        "Logout",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/auth/session-status",
        "auth",
        "核对当前会话，不续期",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/auth/screen-lock-password",
        "auth",
        "设置本人锁屏密码",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/auth/screen-lock",
        "auth",
        "锁定当前会话",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/auth/screen-unlock",
        "auth",
        "解锁当前有效会话",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/auth/session-refresh",
        "auth",
        "Refresh main session",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/auth/activity",
        "auth",
        "Record session activity",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/auth/authorize",
        "auth",
        "Issue operation token",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/users/me",
        "users",
        "Read current user",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/dashboard/delegations/{consent}/overview",
        "dashboard",
        "读取授权人的分析台",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/notices/delegations/{consent}",
        "notices",
        "代办公告列表",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/notices/delegations/{consent}/{id}",
        "notices",
        "代办阅读公告",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/notices/delegations/{consent}/{id}/read",
        "notices",
        "代办公告回执",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/user-center/device-diagnoses",
        "user-center",
        "查询本人的诊断工单",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/device-diagnoses",
        "system",
        "签发设备诊断工单",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/user-center/device-diagnoses/{id}/status",
        "system",
        "读取获准设备状态",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/device-diagnoses/{id}/close",
        "user-center",
        "关闭本人的诊断工单",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/user-center/device-diagnoses/{id}/report",
        "user-center",
        "查看无数据规则变更报告",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/device-diagnoses/{id}/report",
        "user-center",
        "拟定无数据规则变更报告",
        ApiAccess::Authenticated,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/device-diagnoses/{id}/report/approve",
        "user-center",
        "批准无数据规则变更报告",
        ApiAccess::Authenticated,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/device-diagnoses/{id}/report/execute",
        "user-center",
        "执行无数据规则变更报告",
        ApiAccess::Authenticated,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/user-center/emergency-reviews",
        "user-center",
        "读取分派给本人的应急复核记录",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/emergency-reviews/{id}/finding",
        "user-center",
        "提交独立复核结论",
        ApiAccess::Authenticated,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/user-center/business-consents/received",
        "user-center",
        "本账号收到的具名业务同意",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/business-consents/{id}/accept",
        "user-center",
        "当前登录接受具名同意",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/business-consents/{id}/leave",
        "user-center",
        "退出本次登录接受的同意",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/user-center/business-consents",
        "user-center",
        "本人签发的业务代办同意",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/business-consents",
        "user-center",
        "复验后签发业务代办同意",
        ApiAccess::Authenticated,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/business-consents/{id}/withdraw",
        "user-center",
        "撤销本人签发的代办同意",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/user-center/info",
        "user-center",
        "Read current profile",
        ApiAccess::Authenticated
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/info",
        "user-center",
        "Update current profile",
        ApiAccess::Authenticated,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/change-password",
        "user-center",
        "Change current password",
        ApiAccess::Authenticated,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/user-center/upload-avatar",
        "user-center",
        "Upload current avatar",
        ApiAccess::Authenticated,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/user-center/avatar",
        "user-center",
        "Read current avatar",
        // UPG-01 方案 A：只读**自己**的头像，身份来自会话，不接受用户 id 参数。
        ApiAccess::Authenticated
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/user-groups/tree",
        "usage",
        "Read user group tree",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/user-groups/{id}/members",
        "usage",
        "读取授权部门直属成员",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/user-groups/{id}",
        "usage",
        "Read user group detail",
        ApiAccess::Permission
    ),
    endpoint!(
        "PATCH",
        "/api/v1/usage/user-groups/{id}/properties",
        "usage",
        "编辑授权部门属性",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/user-groups/{id}/move",
        "usage",
        "读取授权移动目标",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/usage/user-groups/{id}/move",
        "usage",
        "在授权子树内移动部门",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/usage/user-groups/{id}/children",
        "usage",
        "创建授权部门的子部门",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/usage/user-groups",
        "usage",
        "Create or update user group",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/usage/user-groups/{id}",
        "usage",
        "Delete user group",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/roles",
        "usage",
        "Read roles",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/roles/{id}",
        "usage",
        "Read role detail",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/role-creation",
        "usage",
        "列出可创建角色的部门",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/usage/role-creation",
        "usage",
        "创建租户部门角色",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/user-creation",
        "usage",
        "列出可创建用户的部门",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/usage/user-creation",
        "usage",
        "创建租户部门用户",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PATCH",
        "/api/v1/usage/roles/{id}/properties",
        "usage",
        "编辑授权角色名称和备注",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PATCH",
        "/api/v1/usage/roles/{id}/features",
        "usage",
        "编辑租户角色功能授权",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PATCH",
        "/api/v1/usage/users/{id}/properties",
        "usage",
        "编辑授权用户联系方式",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/usage/roles",
        "usage",
        "Create or update role",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/usage/roles/{id}",
        "usage",
        "Delete role",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/users",
        "usage",
        "Read users",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/users/{id}",
        "usage",
        "Read user detail",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/usage/users",
        "usage",
        "Create or update user",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PATCH",
        "/api/v1/usage/users/{id}/status",
        "usage",
        "Update user status",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/usage/users/{id}/reset-password",
        "usage",
        "Reset user password",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/usage/users/{id}",
        "usage",
        "Delete user",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/usage/users/batch-delete",
        "usage",
        "Batch delete users",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/usage/invitations",
        "usage",
        "Read invitations",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/usage/invitations",
        "usage",
        "Create invitation",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PATCH",
        "/api/v1/usage/invitations/{id}/status",
        "usage",
        "Update invitation status",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/usage/invitations/{id}",
        "usage",
        "Delete invitation",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/device-probe-options",
        "assets",
        "选择可用设备探测方式",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/device-credential-options",
        "assets",
        "选择设备认证凭据",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/device-nodes",
        "assets",
        "选择已分配的节点",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/device-owners",
        "assets",
        "选择设备负责人",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/device-departments",
        "assets",
        "选择资产归属部门",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/platforms",
        "assets",
        "读取设备平台",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/platforms",
        "assets",
        "管理设备平台",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/platforms/default",
        "assets",
        "设置租户默认设备选型",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/platforms/batch",
        "assets",
        "批量管理设备选型",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/groups",
        "assets",
        "读取设备分组",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/groups",
        "assets",
        "管理设备分组",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/devices",
        "assets",
        "Read devices",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/devices",
        "assets",
        "Create device",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PUT",
        "/api/v1/my-assets/devices/{id}",
        "assets",
        "Update device",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/devices/{id}/creator-grant/revoke",
        "assets",
        "撤销创建设备时授予的访问权",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/devices/import",
        "assets",
        "批量导入设备",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/tenant/customers/{id}/devices",
        "system",
        "为辖区客户代建设备",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/self-grant-policy",
        "assets",
        "读取本人范围授权策略",
        ApiAccess::Permission
    ),
    endpoint!(
        "PUT",
        "/api/v1/my-assets/self-grant-policy",
        "assets",
        "设置本人范围授权策略",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PUT",
        "/api/v1/my-assets/grants",
        "assets",
        "维护资产允许规则",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PUT",
        "/api/v1/my-assets/denials",
        "assets",
        "维护资产拒绝规则",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/devices/claimable",
        "assets",
        "查询本部门可认领设备",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/devices/{id}/transfer",
        "assets",
        "同部门设备转移",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/capabilities",
        "assets",
        "查询本人临时授权",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/capabilities",
        "assets",
        "发起设备临时授权",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/capabilities/{id}/approve",
        "assets",
        "审批设备临时授权",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/capabilities/{id}/close",
        "assets",
        "关闭设备临时授权",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/department-transfers",
        "assets",
        "查看跨部门转移工单",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/department-transfers",
        "assets",
        "发起跨部门转移",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/department-transfers/{id}/review",
        "assets",
        "审批跨部门转移",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/department-transfers/{id}/execute",
        "assets",
        "执行跨部门转移",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/devices/{id}/claim",
        "assets",
        "认领本部门待认领设备",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/devices/batch",
        "assets",
        "Run device batch action",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/devices/{id}/monitoring",
        "assets",
        "Read device monitoring",
        ApiAccess::Permission
    ),
    endpoint!(
        "PUT",
        "/api/v1/my-assets/devices/{id}/monitoring",
        "assets",
        "Update device monitoring",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/devices/ssh-host-key",
        "assets",
        "发现 SSH 主机公钥",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/devices/test-connection",
        "assets",
        "Test device connection",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/devices/test-database",
        "assets",
        "测试已登记数据库连接",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/credentials",
        "assets",
        "Read credentials",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/credentials",
        "assets",
        "Create credential",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PUT",
        "/api/v1/my-assets/credentials/{id}",
        "assets",
        "Update credential",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/my-assets/credentials/{id}",
        "assets",
        "Delete credential",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/nodes",
        "assets",
        "Read nodes",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/my-assets/nodes/{id}",
        "assets",
        "Read node detail",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/my-assets/nodes",
        "assets",
        "Create node",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "PUT",
        "/api/v1/my-assets/nodes/{id}",
        "assets",
        "Update node",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/my-assets/nodes/{id}",
        "assets",
        "Delete node",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/remote/database-availability",
        "remote",
        "读取数据库驱动可用状态",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/remote/database-tabs",
        "remote",
        "开启数据库工作台",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/remote/database-tabs/{tab}",
        "remote",
        "检查数据库工作台授权状态",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/remote/database-tabs/{tab}",
        "remote",
        "执行数据库操作",
        ApiAccess::Permission
    ),
    endpoint!(
        "DELETE",
        "/api/v1/remote/database-tabs/{tab}",
        "remote",
        "关闭数据库工作台",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/remote/directory",
        "remote",
        "读取远程资产目录",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/remote/sessions",
        "remote",
        "Open remote session",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/remote/sessions/{sessionId}",
        "remote",
        "Read remote session state",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/remote/sessions/{sessionId}/files",
        "remote",
        "远程文件浏览",
        ApiAccess::Permission
    ),
    endpoint!(
        "DELETE",
        "/api/v1/remote/sessions/{sessionId}",
        "remote",
        "Close remote session",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/remote/recordings",
        "remote",
        "读取远程录像列表",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/remote/recordings/{recordingId}/playback",
        "remote",
        "签发远程录像回放票据",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/remote/recordings/{recordingId}/media",
        "remote",
        "读取录像播放清单",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/remote/recordings/{recordingId}/audit",
        "remote",
        "授权查看录像内容审计页",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/remote/recordings/{recordingId}",
        "remote",
        "删除录像及派生对象",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/remote/recordings/{recordingId}/hold",
        "remote",
        "限期保留录像来源",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/remote/recordings/{recordingId}/audit/{objectId}/body",
        "remote",
        "授权读取单事件审计原文",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/remote/recordings/{recordingId}/media/{objectId}",
        "remote",
        "读取录像视频片段",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/remote/recordings/{recordingId}/export",
        "remote",
        "申请服务器录像导出",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/remote/recordings/{recordingId}/export/{objectId}",
        "remote",
        "流式下载录像导出",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/snmp/config",
        "snmp",
        "Read SNMP config",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/snmp/config",
        "snmp",
        "Save SNMP config",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/snmp/test",
        "snmp",
        "Test SNMP config",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/snmp/runner-test",
        "snmp",
        "Test SNMP runner",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/snmp/push",
        "snmp",
        "Push SNMP config",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/snmp/oid-libraries",
        "snmp",
        "Read SNMP OID libraries",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/snmp/oid-libraries/import",
        "snmp",
        "Import SNMP OID library",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/snmp/oid-libraries/parse",
        "snmp",
        "Parse SNMP OID library",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/snmp/triggers",
        "alerts",
        "Read alert trigger rules",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/snmp/triggers/options",
        "alerts",
        "Read writable trigger targets",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/snmp/triggers/{id}",
        "alerts",
        "Read alert trigger rule detail",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/snmp/triggers",
        "alerts",
        "Create or update alert trigger rule",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/snmp/triggers/{id}",
        "alerts",
        "Delete alert trigger rule",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/snmp/action-rules",
        "alerts",
        "Read alert action rules",
        ApiAccess::Permission
    ),
    // Static path registered before the `/{id}` template so `find_endpoint` (order-sensitive,
    // treats `{id}` as a wildcard by segment count) resolves `/dispatches` to this exact entry.
    endpoint!(
        "GET",
        "/api/v1/snmp/action-rules/dispatches",
        "alerts",
        "Read alert action dispatch log",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/snmp/action-rules/{id}",
        "alerts",
        "Read alert action rule detail",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/snmp/action-rules",
        "alerts",
        "Create or update alert action rule",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/snmp/action-rules/{id}",
        "alerts",
        "Delete alert action rule",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/idcl/scripts",
        "idcl",
        "Read IDCL scripts",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/idcl/bindings",
        "idcl",
        "读取事件任务",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/idcl/runs",
        "idcl",
        "读取任务执行日志",
        ApiAccess::Permission
    ),
    // Static `/scripts/test` must precede the `/{id}` template because endpoint lookup is order-sensitive.
    endpoint!(
        "POST",
        "/api/v1/idcl/scripts/test",
        "idcl",
        "Dry-run test IDCL script",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/idcl/scripts/{id}",
        "idcl",
        "Read IDCL script detail",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/idcl/scripts/{id}/audits",
        "idcl",
        "Read IDCL script audit log",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/idcl/scripts",
        "idcl",
        "Create or update IDCL script",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "DELETE",
        "/api/v1/idcl/scripts/{id}",
        "idcl",
        "Delete IDCL script",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/alerts/records",
        "alerts",
        "Read alert records",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/alerts/live/bootstrap",
        "alerts",
        "Read live alert bootstrap",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/alerts/stream",
        "alerts",
        "Subscribe to live alert stream (SSE)",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/alerts/{id}",
        "alerts",
        "Read alert detail",
        ApiAccess::Permission
    ),
    endpoint!(
        "GET",
        "/api/v1/system/settings/connection-target-policy",
        "system",
        "读取远程测试连接目标策略",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/system/settings/connection-target-policy",
        "system",
        "保存远程测试连接目标策略",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/system/settings/panel-access-whitelist",
        "system",
        "Read panel access whitelist",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/system/settings/panel-access-whitelist",
        "system",
        "Save panel access whitelist",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/system/settings/customization",
        "system",
        "Read system customization",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/system/settings/customization",
        "system",
        "Save system customization",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/system/settings/customization/logo",
        "system",
        "Upload system logo",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/system/audit-logs",
        "system",
        "Read audit logs",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/snmp/action-rules/dispatches/{id}/replay",
        "alerts",
        "Replay a dead-letter alert action dispatch",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "GET",
        "/api/v1/storage/configuration",
        "storage",
        "Read storage targets and policies",
        ApiAccess::Permission
    ),
    endpoint!(
        "POST",
        "/api/v1/storage/targets",
        "storage",
        "Save storage target",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/storage/policies",
        "storage",
        "Save storage policy",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/storage/replicas/format",
        "storage",
        "Format storage replica",
        ApiAccess::Permission,
        op_token
    ),
    endpoint!(
        "POST",
        "/api/v1/security/audit",
        "security",
        "Report frontend security event",
        // FIX-16：该端点对 JWE 信封有受限豁免（`sendBeacon` 无法设置自定义请求头），
        // 因此**必须**要求会话——否则豁免会把它变成匿名可写的公开入口。
        ApiAccess::Authenticated
    ),
];

/// 仍保留在目录中以识别历史请求、但已不再对外提供的接口。
///
/// 这些端点被身份域闸恒拒（`domain_allows` 不含它们），也不出现在角色可授权的目录里。
/// 保留登记而不是删除，是为了让旧客户端仍得到明确的 403，而不是“未登记路由”，
/// 同时避免历史授权记录失去对照。
pub const RETIRED_API_CODES: &[&str] = &[
    "DELETE:/api/v1/usage/invitations/{id}",
    "POST:/api/v1/snmp/test",
    "POST:/api/v1/usage/roles",
    "POST:/api/v1/usage/user-groups",
    "POST:/api/v1/usage/users",
    "POST:/api/v1/usage/users/batch-delete",
];

/// 在身份域闸之前由专用通道处理的非公开端点。
pub const SPECIAL_API_CODES: &[&str] = &["GET:/api/v1/open/app/self"];

/// 是否为已退役接口。复杂度 O(r)，r 为退役清单长度。
pub fn is_retired(code: &str) -> bool {
    RETIRED_API_CODES.contains(&code)
}

/// Finds the registered API endpoint for a request.
///
/// Contract:
/// - `request_path` must be a normalized full API path, for example `/api/v1/users/me`.
/// - Template path segments wrapped in `{}` match exactly one concrete segment.
/// - Query strings are ignored by callers before invoking this function.
/// - Complexity: O(e * s), where `e` is registered endpoint count and `s` is path segment count.
pub fn find_endpoint(method: &str, request_path: &str) -> Option<&'static ApiEndpoint> {
    API_ENDPOINTS.iter().find(|endpoint| {
        endpoint.method == method && path_template_matches(endpoint.path, request_path)
    })
}

/// Builds a full API path for middleware matching.
///
/// Contract:
/// - If Axum exposes a nested path without the API prefix, this function adds the configured
///   prefix.
/// - If the path already has the prefix, it is returned unchanged except for trailing slash trim.
/// - Complexity: O(n) over the path length.
pub fn normalize_request_path(path: &str, api_prefix: &str) -> String {
    let normalized = if path.starts_with(api_prefix) {
        path.to_string()
    } else {
        let suffix = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        format!("{}{}", api_prefix.trim_end_matches('/'), suffix)
    };

    if normalized.len() > 1 {
        normalized.trim_end_matches('/').to_string()
    } else {
        normalized
    }
}

fn path_template_matches(template: &str, actual: &str) -> bool {
    let template_segments = template.split('/').collect::<Vec<_>>();
    let actual_segments = actual.split('/').collect::<Vec<_>>();
    template_segments.len() == actual_segments.len()
        && template_segments
            .iter()
            .zip(actual_segments.iter())
            .all(|(left, right)| is_template_segment(left) || left == right)
}

fn is_template_segment(segment: &str) -> bool {
    segment.len() >= 3 && segment.starts_with('{') && segment.ends_with('}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_nested_api_path() {
        assert_eq!(
            normalize_request_path("/users/me", "/api/v1"),
            "/api/v1/users/me"
        );
    }

    #[test]
    fn normalizes_path_without_leading_slash() {
        assert_eq!(
            normalize_request_path("users/me", "/api/v1"),
            "/api/v1/users/me"
        );
    }

    #[test]
    fn keeps_full_api_path() {
        assert_eq!(
            normalize_request_path("/api/v1/users/me", "/api/v1"),
            "/api/v1/users/me"
        );
    }

    #[test]
    fn matches_registered_static_endpoint() {
        let endpoint = find_endpoint("GET", "/api/v1/users/me").expect("endpoint");
        assert_eq!(endpoint.access, ApiAccess::Authenticated);
    }

    #[test]
    fn personal_machine_identity_precedes_directory_detail() {
        let endpoint = find_endpoint("GET", "/api/v1/open/app/self").expect("个人应用身份端点");
        assert_eq!(endpoint.path, "/api/v1/open/app/self");
        assert_eq!(endpoint.access, ApiAccess::Permission);
    }

    #[test]
    fn matches_template_segments() {
        assert!(path_template_matches(
            "/api/v1/usage/users/{id}",
            "/api/v1/usage/users/user-1"
        ));
        assert!(!path_template_matches(
            "/api/v1/usage/users/{id}",
            "/api/v1/usage/users/user-1/status"
        ));
    }

    #[test]
    fn registers_each_method_and_path_exactly_once() {
        // `find_endpoint` returns the FIRST match, so a duplicate (method, path) silently makes the
        // later entry dead code — and if the two disagree on `access`, the effective authorization
        // level is whichever happens to be registered first. Enforce uniqueness at the source.
        let mut seen = std::collections::HashSet::new();
        for endpoint in API_ENDPOINTS {
            assert!(
                seen.insert((endpoint.method, endpoint.path)),
                "duplicate catalog entry {} {}",
                endpoint.method,
                endpoint.path
            );
        }
    }

    #[test]
    fn alert_read_endpoints_require_permission() {
        // Alert data is permission-gated: being merely authenticated must not be enough to read
        // live alerts, records, or detail. The SSE stream carries the same AlertEventView payloads
        // as the bootstrap endpoint, so it must be gated identically.
        for (method, path) in [
            ("GET", "/api/v1/alerts/live/bootstrap"),
            ("GET", "/api/v1/alerts/records"),
            ("GET", "/api/v1/alerts/stream"),
            ("GET", "/api/v1/alerts/some-alert-id"),
        ] {
            let endpoint = find_endpoint(method, path).expect("alert endpoint");
            assert_eq!(
                endpoint.access,
                ApiAccess::Permission,
                "{method} {path} must be permission-gated"
            );
        }
    }

    #[test]
    fn recording_playback_issue_requires_an_operation_token() {
        let list = find_endpoint("GET", "/api/v1/remote/recordings").expect("recording list");
        assert_eq!(list.access, ApiAccess::Permission);
        let issue = find_endpoint("POST", "/api/v1/remote/recordings/rr-1/playback")
            .expect("playback issue");
        assert!(issue.requires_op_token);
    }

    #[test]
    fn non_public_endpoints_are_domain_gated_or_explicitly_retired() {
        // 目录与身份域白名单是两份清单；任何非公开端点都必须落在其中一份，
        // 否则会被 `domain_allows` 的默认分支恒拒，且无从发现。
        for endpoint in API_ENDPOINTS
            .iter()
            .filter(|endpoint| endpoint.access != ApiAccess::Public)
        {
            if SPECIAL_API_CODES.contains(&endpoint.code) {
                continue;
            }
            let allowed = crate::security::authz::domain_allows(endpoint.code, true, false)
                || crate::security::authz::domain_allows(endpoint.code, false, true);
            assert!(
                allowed || is_retired(endpoint.code),
                "{} 既不在身份域白名单，也未标记 retired",
                endpoint.code
            );
        }
    }

    #[test]
    fn retired_codes_are_registered_unique_and_never_allowed() {
        let mut seen = std::collections::HashSet::new();
        for code in RETIRED_API_CODES {
            assert!(seen.insert(*code), "重复退役登记 {code}");
            let (method, path) = code.split_once(':').expect("退役代码格式");
            let endpoint =
                find_endpoint(method, path).expect("退役端点必须仍在目录中，避免退化成未登记路由");
            assert_ne!(endpoint.access, ApiAccess::Public);
            assert!(!crate::security::authz::domain_allows(code, true, false));
            assert!(!crate::security::authz::domain_allows(code, false, true));
        }
    }

    #[test]
    fn special_codes_are_registered_non_public() {
        for code in SPECIAL_API_CODES {
            let (method, path) = code.split_once(':').expect("专用代码格式");
            let endpoint = find_endpoint(method, path).expect("专用端点必须仍在目录中");
            assert_ne!(endpoint.access, ApiAccess::Public);
        }
    }
}
