pub const USER_CENTER_PROFILE_UPDATE: &str = "user-center.profile.update";
pub const USER_CENTER_PASSWORD_CHANGE: &str = "user-center.password.change";
pub const PLATFORM_PACKAGE_CREATE: &str = "platform.package.create";
pub const PLATFORM_PACKAGE_DELETE_PREFIX: &str = "platform.package.delete:";
pub const PLATFORM_PACKAGE_UPDATE: &str = "platform.package.update";
pub const PLATFORM_TENANT_PACKAGE: &str = "platform.tenant.package";
pub const PLATFORM_TENANT_STATUS: &str = "platform.tenant.status";
pub const PLATFORM_TENANT_VISIT_PREFIX: &str = "platform.tenant.visit:";
pub const PLATFORM_SHADOW_PREFIX: &str = "platform.shadow:";
pub const PLATFORM_DEPARTMENT_CHILD_PREFIX: &str = "platform.department.child:";
pub const PLATFORM_DEPARTMENT_EDIT_PREFIX: &str = "platform.department.edit:";
pub const TENANT_DEPARTMENT_MOVE_PREFIX: &str = "usage.department.move:";
pub const PLATFORM_DEPARTMENT_MOVE_PREFIX: &str = "platform.department.move:";
pub const PLATFORM_CUSTOMER_ASSIGN_PREFIX: &str = "platform.customer.assign:";
pub const PLATFORM_DEPARTMENT_ROOT_PREFIX: &str = "platform.department.root:";
pub const PLATFORM_CODE_REVIEW_PREFIX: &str = "platform.tenant.review:";
pub const PLATFORM_TENANT_NAME_PREFIX: &str = "platform.tenant.name:";
pub const PLATFORM_TENANT_RENAME_PREFIX: &str = "platform.tenant.rename:";
pub const PERSONAL_APP_KEY_PREFIX: &str = "personal.app.key:";
pub const EMERGENCY_FINDING_PREFIX: &str = "emergency.review.finding:";
pub const DIAGNOSIS_REPORT_PREFIX: &str = "diagnosis.report:";
pub const DIAGNOSIS_ISSUE_PREFIX: &str = "diagnosis.issue:";
pub const BUSINESS_CONSENT_PREFIX: &str = "business.consent.issue:";
pub const CUSTOMER_PACKAGE_PREFIX: &str = "tenant.customer.package:";
pub const CUSTOMER_TRANSFER_PREFIX: &str = "tenant.customer.transfer:";
pub const PLATFORM_OPERATOR_CREATE_PREFIX: &str = "platform.operator.create:";
pub const PLATFORM_TENANT_CREATE: &str = "platform.tenant.create";
pub const USAGE_USER_GROUP_WRITE: &str = "usage.user-group.write";
pub const USAGE_USER_GROUP_DELETE: &str = "usage.user-group.delete";
pub const USAGE_ROLE_WRITE: &str = "usage.role.write";
pub const USAGE_ROLE_DELETE: &str = "usage.role.delete";
pub const USAGE_USER_WRITE: &str = "usage.user.write";
pub const USAGE_USER_DELETE: &str = "usage.user.delete";
pub const USAGE_USER_BATCH_DELETE: &str = "usage.user.batch-delete";
pub const USAGE_USER_PASSWORD_RESET: &str = "usage.user.password.reset";
pub const USAGE_USER_STATUS_UPDATE: &str = "usage.user.status.update";
pub const USAGE_INVITATION_CREATE: &str = "usage.invitation.create";
pub const USAGE_INVITATION_DELETE: &str = "usage.invitation.delete";
pub const USAGE_INVITATION_STATUS_UPDATE: &str = "usage.invitation.status.update";
pub const SYSTEM_AUTH_CODE_STATUS_UPDATE: &str = "system.auth-code.status.update";
pub const ASSETS_CREDENTIAL_CREATE: &str = "assets.credential.create";
pub const ASSETS_CREDENTIAL_UPDATE: &str = "assets.credential.update";
pub const ASSETS_CREDENTIAL_DELETE: &str = "assets.credential.delete";
pub const ASSETS_DEVICE_CREATE: &str = "assets.device.create";
pub const ASSETS_PLATFORM_WRITE: &str = "assets.platform.write";
pub const ASSETS_GROUP_WRITE: &str = "assets.group.write";
pub const ASSETS_DEVICE_UPDATE: &str = "assets.device.update";
pub const ASSETS_DEVICE_BATCH_DELETE: &str = "assets.device.batch.delete";
pub const ASSET_CLAIM_PREFIX: &str = "asset.ownership.claim:";
pub const ASSET_TRANSFER_REQUEST: &str = "asset.transfer.request";
pub const ASSET_CAPABILITY_ISSUE: &str = "asset.capability.issue";
pub const ASSET_CAPABILITY_APPROVE_PREFIX: &str = "asset.capability.approve:";
pub const ASSET_CAPABILITY_CLOSE_PREFIX: &str = "asset.capability.close:";
pub const ASSET_TRANSFER_REVIEW_PREFIX: &str = "asset.transfer.review:";
pub const ASSET_TRANSFER_EXECUTE_PREFIX: &str = "asset.transfer.execute:";
pub const ASSETS_NODE_CREATE: &str = "assets.node.create";
pub const ASSETS_NODE_UPDATE: &str = "assets.node.update";
pub const ASSETS_NODE_DELETE: &str = "assets.node.delete";
/// 保留旧前端用途名称以明确拒绝签发和消费。
pub const ASSETS_NODE_ACTION: &str = "assets.node.action";
pub const SNMP_TRIGGER_RULE_WRITE: &str = "snmp.trigger-rule.write";
pub const SNMP_TRIGGER_RULE_DELETE: &str = "snmp.trigger-rule.delete";
pub const SNMP_ACTION_RULE_WRITE: &str = "snmp.action-rule.write";
pub const SNMP_ACTION_RULE_DELETE: &str = "snmp.action-rule.delete";
pub const SNMP_ACTION_DISPATCH_REPLAY: &str = "snmp.action-dispatch.replay";
/// 全局 runner 配置写入：`POST /snmp/config`、`POST /snmp/push`、
/// `POST /snmp/oid-libraries/import` 三条共享同一授权目的。
pub const SNMP_CONFIG_WRITE: &str = "snmp.config.write";
/// 设备级 SNMP 监控配置写入：`PUT /my-assets/devices/{id}/monitoring`。
pub const ASSETS_DEVICE_MONITORING_UPDATE: &str = "assets.device.monitoring.update";
/// 系统设置写入：面板白名单、试连目标策略、站点定制和 LOGO 上传共享授权目的。
pub const SYSTEM_SETTINGS_WRITE: &str = "system.settings.write";
/// 存储配置写入：`POST /storage/targets`、`POST /storage/policies` 共享同一授权目的。
pub const STORAGE_CONFIG_WRITE: &str = "storage.config.write";
/// IDCL 脚本写入：创建/更新脚本（`POST /idcl/scripts`）。
pub const IDCL_SCRIPT_WRITE: &str = "idcl.script.write";
/// IDCL 脚本删除：`DELETE /idcl/scripts/{id}`。
pub const IDCL_SCRIPT_DELETE: &str = "idcl.script.delete";
/// IDCL 脚本干跑：`POST /idcl/scripts/test`。
pub const IDCL_SCRIPT_TEST: &str = "idcl.script.test";

const REMOTE_SESSION_OPEN_PREFIX: &str = "remote.session.open:";
const REMOTE_RECORDING_PLAYBACK_PREFIX: &str = "remote.recording.playback:";
const MAX_SCOPE_LEN: usize = 192;

/// Validates an op-token scope supplied by the frontend.
///
/// Contract:
/// - Scope is a stable authorization purpose, not an API path.
/// - Only ASCII alphanumeric plus `-`, `_`, `.`, and `:` are accepted.
/// - Complexity: O(n) over scope length.
pub fn validate_scope(scope: &str) -> Option<String> {
    let normalized = scope.trim();
    if normalized == ASSETS_NODE_ACTION
        || normalized.is_empty()
        || normalized.len() > MAX_SCOPE_LEN
        || !normalized
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return None;
    }
    Some(normalized.to_string())
}

pub fn supports_silent_authorization_scope(scope: &str) -> bool {
    let Some(normalized) = validate_scope(scope) else {
        return false;
    };
    if recording_audit_scope(&normalized).is_some() {
        return true;
    }
    if let Some(id) = [
        ASSET_TRANSFER_EXECUTE_PREFIX,
        ASSET_CAPABILITY_APPROVE_PREFIX,
        ASSET_CAPABILITY_CLOSE_PREFIX,
    ]
    .iter()
    .find_map(|prefix| normalized.strip_prefix(*prefix))
    {
        return uuid::Uuid::try_parse(id).is_ok_and(|uuid| uuid.to_string() == id);
    }
    if let Some(review) = normalized.strip_prefix(ASSET_TRANSFER_REVIEW_PREFIX) {
        let mut parts = review.split(':');
        return matches!((parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(id), Some("manager" | "admin"), Some("true" | "false"), None)
                if uuid::Uuid::try_parse(id).is_ok_and(|uuid| uuid.to_string() == id));
    }
    if let Some(target) = normalized.strip_prefix(ASSET_CLAIM_PREFIX) {
        return target.rsplit_once(':').is_some_and(|(id, version)| {
            crate::security::input::normalize_identifier(id, "设备 ID", 64).is_ok()
                && version
                    .parse::<i64>()
                    .is_ok_and(|n| n > 0 && n.to_string() == version)
        });
    }
    for prefix in [
        REMOTE_SESSION_OPEN_PREFIX,
        REMOTE_RECORDING_PLAYBACK_PREFIX,
        "remote.recording.hold:",
        "remote.recording.delete:",
    ] {
        if let Some(id) = normalized.strip_prefix(prefix) {
            return !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        }
    }
    for prefix in [
        PLATFORM_PACKAGE_DELETE_PREFIX,
        PLATFORM_TENANT_VISIT_PREFIX,
        PLATFORM_SHADOW_PREFIX,
        PLATFORM_DEPARTMENT_CHILD_PREFIX,
        PLATFORM_DEPARTMENT_EDIT_PREFIX,
        PLATFORM_DEPARTMENT_MOVE_PREFIX,
        TENANT_DEPARTMENT_MOVE_PREFIX,
        PLATFORM_CUSTOMER_ASSIGN_PREFIX,
        "asset.cross.request:",
        "asset.cross.review:",
        "asset.cross.execute:",
        "asset.cross.cancel:",
        "remote.session.terminate:",
        PLATFORM_DEPARTMENT_ROOT_PREFIX,
        PLATFORM_CODE_REVIEW_PREFIX,
        PLATFORM_TENANT_NAME_PREFIX,
        PLATFORM_TENANT_RENAME_PREFIX,
        PERSONAL_APP_KEY_PREFIX,
        EMERGENCY_FINDING_PREFIX,
        DIAGNOSIS_REPORT_PREFIX,
        DIAGNOSIS_ISSUE_PREFIX,
        BUSINESS_CONSENT_PREFIX,
        CUSTOMER_PACKAGE_PREFIX,
        CUSTOMER_TRANSFER_PREFIX,
        PLATFORM_OPERATOR_CREATE_PREFIX,
        "platform.iam.edit:",
    ] {
        if let Some(binding) = normalized.strip_prefix(prefix) {
            return binding.split(':').all(|part| !part.is_empty());
        }
    }
    matches!(
        normalized.as_str(),
        PLATFORM_TENANT_CREATE
            | PLATFORM_TENANT_PACKAGE
            | PLATFORM_TENANT_STATUS
            | PLATFORM_PACKAGE_CREATE
            | PLATFORM_PACKAGE_UPDATE
            | USER_CENTER_PROFILE_UPDATE
            | USER_CENTER_PASSWORD_CHANGE
            | USAGE_USER_GROUP_WRITE
            | USAGE_USER_GROUP_DELETE
            | USAGE_ROLE_WRITE
            | USAGE_ROLE_DELETE
            | USAGE_USER_WRITE
            | USAGE_USER_DELETE
            | USAGE_USER_BATCH_DELETE
            | USAGE_USER_PASSWORD_RESET
            | USAGE_USER_STATUS_UPDATE
            | USAGE_INVITATION_CREATE
            | USAGE_INVITATION_DELETE
            | USAGE_INVITATION_STATUS_UPDATE
            | SYSTEM_AUTH_CODE_STATUS_UPDATE
            | ASSETS_CREDENTIAL_CREATE
            | ASSETS_CREDENTIAL_UPDATE
            | ASSETS_CREDENTIAL_DELETE
            | ASSETS_DEVICE_CREATE
            | ASSETS_PLATFORM_WRITE
            | ASSETS_GROUP_WRITE
            | ASSETS_DEVICE_UPDATE
            | ASSET_TRANSFER_REQUEST
            | ASSET_CAPABILITY_ISSUE
            | ASSETS_DEVICE_BATCH_DELETE
            | ASSETS_NODE_CREATE
            | ASSETS_NODE_UPDATE
            | ASSETS_NODE_DELETE
            | SNMP_TRIGGER_RULE_WRITE
            | SNMP_TRIGGER_RULE_DELETE
            | SNMP_ACTION_RULE_WRITE
            | SNMP_ACTION_RULE_DELETE
            | SNMP_ACTION_DISPATCH_REPLAY
            | SNMP_CONFIG_WRITE
            | ASSETS_DEVICE_MONITORING_UPDATE
            | SYSTEM_SETTINGS_WRITE
            | STORAGE_CONFIG_WRITE
            | IDCL_SCRIPT_WRITE
            | IDCL_SCRIPT_DELETE
            | IDCL_SCRIPT_TEST
    )
}

/// 精确解析审计页/单事件用途，禁止删除等其他录像操作混入静默授权。
pub fn recording_audit_scope(scope: &str) -> Option<&str> {
    let parts: Vec<_> = scope
        .strip_prefix("remote.recording.audit.")?
        .split(':')
        .collect();
    let valid_id = |value: &str| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    match parts.as_slice() {
        ["view", recording] if valid_id(recording) => Some(recording),
        ["view" | "copy" | "download", recording, object, ordinal]
            if valid_id(recording)
                && uuid::Uuid::parse_str(object).is_ok()
                && ordinal.parse::<u32>().is_ok_and(|value| value <= 100000) =>
        {
            Some(recording)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_requires_device_and_positive_canonical_version() {
        assert!(supports_silent_authorization_scope(
            "asset.ownership.claim:dev:part.1:2"
        ));
        for scope in [
            "asset.ownership.claim::1",
            "asset.ownership.claim:dev:0",
            "asset.ownership.claim:dev:01",
            "asset.ownership.claim:dev",
        ] {
            assert!(!supports_silent_authorization_scope(scope));
        }
    }

    #[test]
    fn transfer_review_binds_ticket_seat_and_decision() {
        let ticket = "dc475eec-4248-49d3-8ffc-053e3030fbaa";
        assert!(supports_silent_authorization_scope(&format!(
            "{ASSET_TRANSFER_REVIEW_PREFIX}{ticket}:manager:false"
        )));
        assert!(supports_silent_authorization_scope(&format!(
            "{ASSET_TRANSFER_EXECUTE_PREFIX}{ticket}"
        )));
        for suffix in ["", ":admin", ":member:true", ":manager:true:extra"] {
            assert!(!supports_silent_authorization_scope(&format!(
                "{ASSET_TRANSFER_REVIEW_PREFIX}{ticket}{suffix}"
            )));
        }
    }

    #[test]
    fn recording_audit_scopes_are_exact_and_bounded() {
        assert!(supports_silent_authorization_scope(
            "remote.recording.audit.view:rr-1"
        ));
        assert!(supports_silent_authorization_scope(
            "remote.recording.audit.copy:rr-1:00000000-0000-0000-0000-000000000001:0"
        ));
        for scope in [
            "remote.recording.audit.delete:rr-1",
            "remote.recording.audit.copy:rr-1",
            "remote.recording.audit.view:rr-1:bad:0",
            "remote.recording.audit.view:rr-1:00000000-0000-0000-0000-000000000001:100001",
        ] {
            assert!(!supports_silent_authorization_scope(scope));
        }
    }

    #[test]
    fn validates_scope_format() {
        assert!(supports_silent_authorization_scope(
            ASSETS_DEVICE_BATCH_DELETE
        ));
        assert!(!supports_silent_authorization_scope(
            "assets.device.batch.start"
        ));
        assert_eq!(
            validate_scope("usage.user.write").as_deref(),
            Some("usage.user.write")
        );
        assert!(validate_scope("../bad").is_none());
        assert!(validate_scope(ASSETS_NODE_ACTION).is_none());
        assert!(!supports_silent_authorization_scope(ASSETS_NODE_ACTION));
    }

    #[test]
    fn platform_management_supports_scoped_authorization() {
        assert!(supports_silent_authorization_scope(
            "platform.tenant.rename:Old:New"
        ));
        for scope in [
            PLATFORM_TENANT_CREATE,
            PLATFORM_TENANT_PACKAGE,
            PLATFORM_TENANT_STATUS,
            PLATFORM_PACKAGE_CREATE,
            PLATFORM_PACKAGE_UPDATE,
        ] {
            assert!(supports_silent_authorization_scope(scope));
        }
    }

    #[test]
    fn remote_session_supports_scoped_authorization() {
        assert!(supports_silent_authorization_scope(
            "remote.session.open:device-1"
        ));
        assert!(supports_silent_authorization_scope("usage.user.write"));
    }

    #[test]
    fn recording_scope_supports_only_exact_identifiers() {
        assert!(supports_silent_authorization_scope(
            "remote.recording.playback:rr-1"
        ));
        for scope in [
            "remote.recording.playback:",
            "remote.recording.playback:rr:1",
            "remote.recording.playbackx:rr-1",
        ] {
            assert!(!supports_silent_authorization_scope(scope));
        }
    }

    #[test]
    fn snmp_rule_scopes_support_silent_authorization() {
        assert!(supports_silent_authorization_scope(SNMP_TRIGGER_RULE_WRITE));
        assert!(supports_silent_authorization_scope(
            SNMP_TRIGGER_RULE_DELETE
        ));
        assert!(supports_silent_authorization_scope(SNMP_ACTION_RULE_WRITE));
        assert!(supports_silent_authorization_scope(SNMP_ACTION_RULE_DELETE));
        assert!(supports_silent_authorization_scope(
            SNMP_ACTION_DISPATCH_REPLAY
        ));
        // A near-miss token must not slip through the whitelist.
        assert!(!supports_silent_authorization_scope(
            "snmp.action-rule.exec"
        ));
    }
}
