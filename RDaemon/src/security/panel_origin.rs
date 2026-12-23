//! 面板访问白名单的 origin 强制判定（台账 FIX-01）。
//!
//! 单一事实源是 `system_settings` 的 `panel.access.whitelist`。完整消费链路（静态可追踪）：
//!
//! 1. `repository/system.rs` 读写该键；
//! 2. `service/system.rs::parse_whitelist` 解析并派生 `effective_origin_patterns`；
//! 3. 本模块把浏览器 `Origin` 与派生结果比对；
//! 4. `plugin/gateway_control.rs::authorize_origin` 通过受信 Unix 控制面下发放行/拒绝；
//! 5. `bin/base_connection_gateway.rs` 在 WebSocket 升级前执行拒绝（失败即拒绝，fail-closed）。
//!
//! 条目规则与 `service/system.rs` 的写入校验保持一致：仅 `http(s)://host[:port]`，
//! host 允许单个前导 `*.` 通配标签，单行 ≤253 字节，最多 500 条。

use std::net::Ipv6Addr;

/// 单个 origin / 条目的字节上限，与 `service/system.rs::MAX_WHITELIST_ENTRY_BYTES` 对齐。
pub const MAX_ORIGIN_BYTES: usize = 253;

/// 规范化浏览器 `Origin` 头，产出可直接与 `effective_origin_patterns` 比较的小写字符串。
///
/// 拒绝：空值、超长、空白或控制字符、非 http(s) scheme、带路径/查询/片段/用户信息、
/// 非法 host 或端口。任一项不满足即返回 `None`，调用方必须按拒绝处理。
pub fn normalize_origin(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_ORIGIN_BYTES {
        return None;
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let lowered = raw.to_ascii_lowercase();
    let (scheme, host, port) = split_origin(&lowered)?;
    if !is_valid_host(host) || !port.is_none_or(is_valid_port) {
        return None;
    }
    let mut normalized = String::with_capacity(lowered.len());
    normalized.push_str(scheme);
    normalized.push_str("://");
    normalized.push_str(host);
    if let Some(port) = port {
        normalized.push(':');
        normalized.push_str(port);
    }
    Some(normalized)
}

/// 白名单派生结果是否放行该 origin。`origin` 必须已由 [`normalize_origin`] 规范化。
pub fn origin_matches_any(patterns: &[String], origin: &str) -> bool {
    let origin = origin.to_ascii_lowercase();
    patterns
        .iter()
        .any(|pattern| pattern_matches(pattern, &origin))
}

/// 未配置任何白名单条目时的同源回退：比较 `Origin` 的 authority 与反向代理传入的 `Host`。
///
/// 缺省端口按 origin 的 scheme 默认端口补齐，避免 `example.com` 与 `example.com:443`
/// 被误判为不同源；任何一侧不可解析即视为不匹配。
pub fn origin_authority_matches_host(origin: &str, host: &str) -> bool {
    let host = host.trim();
    if host.is_empty() || host.len() > MAX_ORIGIN_BYTES {
        return false;
    }
    let lowered_origin = origin.to_ascii_lowercase();
    let Some((scheme, origin_host, origin_port)) = split_origin(&lowered_origin) else {
        return false;
    };
    let lowered_host = host.to_ascii_lowercase();
    let Some((host_name, host_port)) = split_authority(&lowered_host) else {
        return false;
    };
    if !is_valid_host(host_name) || !host_port.is_none_or(is_valid_port) {
        return false;
    }
    origin_host == host_name
        && effective_port(scheme, origin_port) == effective_port(scheme, host_port)
}

/// 单个白名单条目与 origin 的匹配：scheme 与端口必须相等，host 支持单个前导 `*.` 通配标签。
fn pattern_matches(pattern: &str, origin: &str) -> bool {
    let lowered_pattern = pattern.to_ascii_lowercase();
    let Some((pattern_scheme, pattern_host, pattern_port)) = split_origin(&lowered_pattern) else {
        return false;
    };
    let Some((origin_scheme, origin_host, origin_port)) = split_origin(origin) else {
        return false;
    };
    if pattern_scheme != origin_scheme
        || effective_port(pattern_scheme, pattern_port)
            != effective_port(origin_scheme, origin_port)
    {
        return false;
    }
    match pattern_host.strip_prefix("*.") {
        Some(suffix) => {
            // `*.example.com` 只覆盖 `example.com` 之前至少一个标签，绝不匹配 `evil-example.com`。
            !suffix.is_empty()
                && origin_host.len() > suffix.len()
                && origin_host.ends_with(suffix)
                && origin_host.as_bytes()[origin_host.len() - suffix.len() - 1] == b'.'
        }
        None => pattern_host == origin_host,
    }
}

/// 拆分 `scheme://host[:port]`，拒绝任何路径、查询、片段与用户信息。
fn split_origin(value: &str) -> Option<(&str, &str, Option<&str>)> {
    let (scheme, authority) = if let Some(rest) = value.strip_prefix("https://") {
        ("https", rest)
    } else {
        ("http", value.strip_prefix("http://")?)
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return None;
    }
    let (host, port) = split_authority(authority)?;
    Some((scheme, host, port))
}

/// 拆分 authority 为 host 与可选端口，保留 IPv6 字面量的方括号。
fn split_authority(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        let host = &authority[..=end];
        let tail = &authority[end + 1..];
        if tail.is_empty() {
            return Some((host, None));
        }
        let port = tail.strip_prefix(':')?;
        if port.is_empty() {
            return None;
        }
        return Some((host, Some(port)));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => {
            if port.is_empty() {
                return None;
            }
            Some((host, Some(port)))
        }
        None => Some((authority, None)),
    }
}

/// host 校验：允许 ASCII 域名标签链或方括号包裹的 IPv6 字面量。
fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_ORIGIN_BYTES {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[') {
        let Some(inner) = inner.strip_suffix(']') else {
            return false;
        };
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

/// 端口校验：纯数字、落在 u16 内且非 0。
fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.chars().all(|c| c.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|value| value != 0)
}

/// 缺省端口补齐：显式端口优先，否则按 scheme 取默认端口。
fn effective_port(scheme: &str, port: Option<&str>) -> u16 {
    port.and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(if scheme == "https" { 443 } else { 80 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterns(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|entry| entry.to_string()).collect()
    }

    #[test]
    fn normalizes_case_and_keeps_explicit_port() {
        assert_eq!(
            normalize_origin("HTTPS://App.Example.COM:8443"),
            Some("https://app.example.com:8443".to_string())
        );
        assert_eq!(
            normalize_origin("http://example.com"),
            Some("http://example.com".to_string())
        );
    }

    #[test]
    fn normalizes_bracketed_ipv6_literals() {
        assert_eq!(
            normalize_origin("https://[::1]:8443"),
            Some("https://[::1]:8443".to_string())
        );
    }

    #[test]
    fn rejects_origin_forms_that_can_never_be_an_authority() {
        for invalid in [
            "",
            "null",
            "javascript:alert(1)",
            "ftp://example.com",
            "https://example.com/panel",
            "https://example.com?x=1",
            "https://example.com#frag",
            "user@example.com",
            "https://user:pass@example.com",
            "https://exa mple.com",
            "https://example.com:0",
            "https://example.com:99999",
            "https://example.com:",
            "https://.example.com",
            "https://example..com",
            "https://exa$mple.com",
        ] {
            assert!(normalize_origin(invalid).is_none(), "{invalid} 必须被拒绝");
        }
        let oversized = format!("https://{}.com", "a".repeat(MAX_ORIGIN_BYTES));
        assert!(normalize_origin(&oversized).is_none());
    }

    #[test]
    fn stored_patterns_allow_and_deny_the_expected_origins() {
        let derived = patterns(&["https://app.example.com:8443", "http://example.com"]);
        assert!(origin_matches_any(&derived, "https://app.example.com:8443"));
        assert!(origin_matches_any(&derived, "http://example.com"));
        // 负向用例：scheme、端口、主机任一不同都必须拒绝。
        assert!(!origin_matches_any(&derived, "http://app.example.com:8443"));
        assert!(!origin_matches_any(&derived, "https://app.example.com"));
        assert!(!origin_matches_any(&derived, "https://app.example.com:443"));
        assert!(!origin_matches_any(
            &derived,
            "https://other.example.com:8443"
        ));
        assert!(!origin_matches_any(&derived, "http://example.com:8080"));
        assert!(!origin_matches_any(&[], "https://app.example.com:8443"));
    }

    #[test]
    fn wildcard_host_covers_only_real_subdomains() {
        let derived = patterns(&["https://*.cdn.example.com"]);
        assert!(origin_matches_any(&derived, "https://a.cdn.example.com"));
        assert!(origin_matches_any(&derived, "https://a.b.cdn.example.com"));
        // 后缀伪装与裸域不得放行。
        assert!(!origin_matches_any(
            &derived,
            "https://evil-cdn.example.com"
        ));
        assert!(!origin_matches_any(&derived, "https://cdn.example.com"));
        assert!(!origin_matches_any(&derived, "http://a.cdn.example.com"));
    }

    #[test]
    fn forwarded_panel_ports_do_not_expand_authority() {
        let mapped = patterns(&["https://aurorix.cn:10240", "https://example.org:443"]);
        assert!(origin_matches_any(&mapped, "https://aurorix.cn:10240"));
        assert!(origin_matches_any(&mapped, "https://example.org"));
        for rejected in [
            "https://aurorix.cn",
            "https://aurorix.cn:10241",
            "https://sub.aurorix.cn:10240",
            "https://aurorix.cn.example:10240",
            "http://aurorix.cn:10240",
        ] {
            assert!(!origin_matches_any(&mapped, rejected));
        }
    }

    #[test]
    fn malformed_patterns_never_allow_anything() {
        for malformed in ["", "*.", "*.example.com/path", "https://", "example.com"] {
            assert!(!origin_matches_any(
                &patterns(&[malformed]),
                "https://a.example.com"
            ));
        }
    }

    #[test]
    fn same_origin_fallback_compares_authority_and_default_port() {
        assert!(origin_authority_matches_host(
            "https://example.com",
            "example.com"
        ));
        assert!(origin_authority_matches_host(
            "https://example.com",
            "example.com:443"
        ));
        assert!(origin_authority_matches_host(
            "http://example.com",
            "example.com:80"
        ));
        assert!(origin_authority_matches_host(
            "https://example.com:8443",
            "example.com:8443"
        ));
        // 端口不同或 Host 缺失时必须拒绝。
        assert!(!origin_authority_matches_host(
            "https://example.com:8443",
            "example.com:443"
        ));
        assert!(!origin_authority_matches_host("https://example.com", ""));
        assert!(!origin_authority_matches_host(
            "https://example.com",
            "evil.example.com"
        ));
        assert!(!origin_authority_matches_host(
            "https://example.com",
            "example.com/path"
        ));
    }
}
