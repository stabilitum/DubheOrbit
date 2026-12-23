use serde::{Deserialize, Serialize};

/// Source of a returned settings view: `database` when a persisted value exists, `default` when
/// the response falls back to the built-in/config default because no row is stored yet. Kept as a
/// small owned enum so both the panel-whitelist and customization views can report provenance.
pub const SETTINGS_SOURCE_DATABASE: &str = "database";
pub const SETTINGS_SOURCE_DEFAULT: &str = "default";

/// 远程试连网段策略及最后修改信息。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionTargetPolicyView {
    #[serde(flatten)]
    pub policy: crate::security::connection_target::ConnectionTargetPolicy,
    pub updated_at: i64,
    pub source: String,
    pub updated_by_username: String,
}

/// 保存目标策略；未知字段拒绝，写入前消费系统设置 op-token。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveConnectionTargetPolicyRequest {
    pub allow_cidrs: Vec<String>,
    pub deny_cidrs: Vec<String>,
    pub op_token: Option<String>,
}

/// Panel access whitelist view, mirroring the frontend `PanelAccessWhitelistView`.
///
/// - `entries` is the parsed, de-duplicated, order-preserving list derived from `raw_text`.
/// - `effective_origin_patterns` is the normalized origin match-list consumed by the Gateway
///   origin gate: `security/panel_origin.rs` matches the browser `Origin` against this list and
///   `plugin/gateway_control.rs::authorize_origin` returns the verdict to
///   `bin/base_connection_gateway.rs`, which rejects the WebSocket upgrade before it is admitted.
/// - `source` is one of [`SETTINGS_SOURCE_DATABASE`] / [`SETTINGS_SOURCE_DEFAULT`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PanelAccessWhitelistView {
    pub entries: Vec<String>,
    pub raw_text: String,
    pub effective_origin_patterns: Vec<String>,
    pub updated_at: i64,
    pub source: String,
    pub updated_by_username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum LayoutMode {
    Left,
    Top,
    #[default]
    LeftTop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LayoutPolicy {
    pub layout_mode: LayoutMode,
    pub show_tags_view: bool,
    pub show_logo: bool,
    pub show_footer: bool,
    pub show_theme_switch: bool,
    pub show_screenfull: bool,
    pub show_search_menu: bool,
    pub cache_tags_view: bool,
    pub show_grey_mode: bool,
    pub show_color_weakness: bool,
    pub grey_dates: Vec<String>,
}

impl Default for LayoutPolicy {
    fn default() -> Self {
        Self {
            layout_mode: LayoutMode::LeftTop,
            show_tags_view: true,
            show_logo: true,
            show_footer: true,
            show_theme_switch: true,
            show_screenfull: true,
            show_search_menu: true,
            cache_tags_view: false,
            show_grey_mode: false,
            show_color_weakness: false,
            grey_dates: Vec::new(),
        }
    }
}

/// 三种固定宽度的日历规则：DD、MM-DD、YYYY-MM-DD。闰日按实际日期匹配。
fn valid_grey_date(rule: &str) -> bool {
    if !rule.is_ascii()
        || !rule
            .split('-')
            .all(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
    {
        return false;
    }
    let fields: Vec<_> = rule.split('-').collect();
    let (year, month, day) = match fields.as_slice() {
        [d] if d.len() == 2 => (2000, 1, *d),
        [m, d] if m.len() == 2 && d.len() == 2 => (2000, m.parse().unwrap_or(0), *d),
        [y, m, d] if y.len() == 4 && m.len() == 2 && d.len() == 2 => {
            (y.parse().unwrap_or(0), m.parse().unwrap_or(0), *d)
        }
        _ => return false,
    };
    year > 0
        && time::Month::try_from(month).ok().is_some_and(|month| {
            time::Date::from_calendar_date(year, month, day.parse().unwrap_or(0)).is_ok()
        })
}

impl LayoutPolicy {
    pub fn valid(&self) -> bool {
        self.grey_dates.len() <= 64
            && self
                .grey_dates
                .iter()
                .all(|rule| rule.len() <= 10 && valid_grey_date(rule))
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    #[test]
    fn calendar_rules_cover_leap_days_and_reject_invalid_fields() {
        for rule in ["31", "02-29", "2028-02-29"] {
            assert!(valid_grey_date(rule));
        }
        for rule in [
            "",
            "00",
            "32",
            "02-30",
            "2026-02-29",
            "0000-01-01",
            "-1",
            "1-1",
        ] {
            assert!(!valid_grey_date(rule));
        }
    }
}

/// System customization view, mirroring the frontend `SystemCustomizationView`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemCustomizationView {
    pub password_policy: crate::password_policy::PasswordPolicy,
    pub default_password_policy: crate::password_policy::PasswordPolicy,
    pub site_description: String,
    pub site_copyright: String,
    pub site_favicon: String,
    pub default_site_name: String,
    pub login_captcha_enabled: bool,
    pub default_login_captcha_enabled: bool,
    pub logo_max_bytes: usize,
    pub logo_allowed_mime_types: Vec<String>,
    pub layout: LayoutPolicy,
    pub site_name: String,
    pub site_logo_url: String,
    pub anti_debug_enabled: bool,
    pub icp_text: String,
    pub session_idle_timeout_seconds: u64,
    pub watermark_enabled: bool,
    pub remote_watermark_enabled: bool,
    pub updated_at: i64,
    pub source: String,
    pub updated_by_username: String,
}

/// Public runtime UI settings, mirroring the frontend `RuntimeUiSettings`. This is the unauthenticated
/// projection of the customization record consumed before login (site name/logo/watermark/etc).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeUiSettingsView {
    pub site_description: String,
    pub site_copyright: String,
    pub site_favicon: String,
    pub layout: LayoutPolicy,
    pub site_name: String,
    pub site_logo_url: String,
    pub anti_debug_enabled: bool,
    pub icp_text: String,
    pub session_idle_timeout_seconds: u64,
    pub watermark_enabled: bool,
    pub remote_watermark_enabled: bool,
}

/// Save request for the panel access whitelist, mirroring the frontend `SavePanelAccessWhitelistPayload`.
/// `deny_unknown_fields` rejects unexpected keys so a client can never smuggle extra state.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SavePanelAccessWhitelistRequest {
    pub raw_text: String,
    /// 二次授权 token（scope `system.settings.write`）；缺失即拒绝。
    pub op_token: Option<String>,
}

/// Save request for system customization, mirroring the frontend `SaveSystemCustomizationPayload`.
/// The logo URL is intentionally absent: it is managed only through the dedicated upload endpoint.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveSystemCustomizationRequest {
    pub layout: Option<LayoutPolicy>,
    pub site_name: String,
    pub anti_debug_enabled: bool,
    pub icp_text: String,
    pub session_idle_timeout_seconds: u64,
    pub watermark_enabled: bool,
    pub remote_watermark_enabled: bool,
    /// 二次授权 token（scope `system.settings.write`）；缺失即拒绝。
    pub op_token: Option<String>,
}

/// 仅修改站点标识和水印，不接收安全、会话或布局字段。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveBrandSettings {
    pub site_name: String,
    pub icp_text: String,
    pub watermark_enabled: bool,
    pub remote_watermark_enabled: bool,
    pub op_token: String,
}

/// 网站基础配置独立提交，保留并发更新的水印和布局。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SiteSettings {
    pub site_name: String,
    pub site_description: String,
    pub site_copyright: String,
    pub site_favicon: String,
    pub icp_text: String,
    pub reset_logo: bool,
    pub op_token: String,
}

/// 独立设置面板可以修改的单一平台设置，键名不由客户端提供。
pub enum PlatformSettingChange {
    Watermark(bool, bool),
    Layout(LayoutPolicy),
    SessionIdleTimeout(u64),
    LoginCaptcha(bool),
    Password(crate::password_policy::PasswordPolicy),
}
