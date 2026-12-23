//! IDCL 能力白名单。每个脚本创建时显式授权一组能力；运行时任何受管副作用调用前
//! 都强制检查对应能力，未授权即拒绝并记入审计（deny-by-default，对齐 CLAUDE.md 安全基线）。
//!
//! Phase A 仅开放纯逻辑 + 受管 notify/db/log；网络（http/snmp）、致动类（ssh/file/power）
//! 能力预留枚举但 Phase A 不实现，调用会在 stdlib 层报"能力未装配"。

use std::collections::HashSet;

/// 能力枚举。字符串形态用于持久化（idcl_scripts.capabilities 数组）与前端勾选。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    LogInfo,
    NotifyEmail,
    NotifyWebhook,
    NotifySms,
    DbRead,
    DbWrite,
    // 以下为后续 Phase 预留，Phase A 授权无效（stdlib 未实现）。
    SnmpQuery,
    HttpGet,
    SshExec,
    FileRead,
    FileWrite,
}

impl Capability {
    /// 从字符串解析能力（返回 Option 而非 Result，语义上是"可选解析"而非 FromStr 契约）。
    /// 未知字符串返回 None，由调用方决定拒绝策略。
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "log.info" => Some(Self::LogInfo),
            "notify.email" => Some(Self::NotifyEmail),
            "notify.webhook" => Some(Self::NotifyWebhook),
            "notify.sms" => Some(Self::NotifySms),
            "db.read" => Some(Self::DbRead),
            "db.write" => Some(Self::DbWrite),
            "snmp.query" => Some(Self::SnmpQuery),
            "http.get" => Some(Self::HttpGet),
            "ssh.exec" => Some(Self::SshExec),
            "file.read" => Some(Self::FileRead),
            "file.write" => Some(Self::FileWrite),
            _ => None,
        }
    }

    /// 能力的规范字符串（持久化 / 展示）。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LogInfo => "log.info",
            Self::NotifyEmail => "notify.email",
            Self::NotifyWebhook => "notify.webhook",
            Self::NotifySms => "notify.sms",
            Self::DbRead => "db.read",
            Self::DbWrite => "db.write",
            Self::SnmpQuery => "snmp.query",
            Self::HttpGet => "http.get",
            Self::SshExec => "ssh.exec",
            Self::FileRead => "file.read",
            Self::FileWrite => "file.write",
        }
    }

    /// Phase A 是否已实现（可被授权并生效）。预留能力返回 false。
    pub fn is_available(&self) -> bool {
        matches!(
            self,
            Self::LogInfo
                | Self::NotifyEmail
                | Self::NotifyWebhook
                | Self::NotifySms
                | Self::DbRead
                | Self::DbWrite
        )
    }
}

/// 已授权能力集合。运行时上下文持有，stdlib 调用前查询。
#[derive(Debug, Clone, Default)]
pub struct CapabilitySet {
    granted: HashSet<Capability>,
}

impl CapabilitySet {
    /// 从字符串切片构建。未知或不可用（预留）能力被静默忽略——调用时自然因未授权被拒。
    pub fn from_strings(items: &[String]) -> Self {
        let granted = items
            .iter()
            .filter_map(|s| Capability::from_str(s))
            .filter(|c| c.is_available())
            .collect();
        Self { granted }
    }

    pub fn contains(&self, cap: Capability) -> bool {
        self.granted.contains(&cap)
    }

    /// 检查能力，未授权返回统一错误。
    pub fn require(&self, cap: Capability) -> crate::idcl::IdclResult<()> {
        if self.contains(cap) {
            Ok(())
        } else {
            Err(crate::idcl::IdclError::permission_denied(format!(
                "脚本未授权能力 '{}'",
                cap.as_str()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_capabilities() {
        assert_eq!(
            Capability::from_str("notify.email"),
            Some(Capability::NotifyEmail)
        );
        assert_eq!(Capability::from_str("DB.WRITE"), Some(Capability::DbWrite));
        assert_eq!(Capability::from_str("unknown.cap"), None);
    }

    #[test]
    fn reserved_capabilities_are_not_available() {
        assert!(!Capability::SshExec.is_available());
        assert!(Capability::NotifyEmail.is_available());
    }

    #[test]
    fn capability_set_filters_unavailable() {
        let set = CapabilitySet::from_strings(&[
            "notify.email".to_string(),
            "ssh.exec".to_string(), // 预留，应被过滤
        ]);
        assert!(set.contains(Capability::NotifyEmail));
        assert!(!set.contains(Capability::SshExec));
    }

    #[test]
    fn require_denies_ungranted() {
        let set = CapabilitySet::default();
        let err = set.require(Capability::NotifyEmail).unwrap_err();
        assert_eq!(
            err.kind,
            crate::idcl::error::IdclErrorKind::PermissionDenied
        );
    }
}
