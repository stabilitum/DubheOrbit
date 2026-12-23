use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::{HeaderName, HeaderValue, Method};
use time::OffsetDateTime;
use tokio::sync::broadcast;

use crate::config::{
    AppConfig, DEV_ONLY_CAPTCHA_SECRET, DEV_ONLY_CREDENTIAL_SECRET, DEV_ONLY_OP_TOKEN_SECRET,
    DEV_ONLY_PLAYBACK_TOKEN_SECRET, DEV_ONLY_SESSION_SECRET,
};
use crate::domain::alerts::AlertChange;
use crate::infrastructure::DataAccess;
use crate::security::MIN_SECRET_BYTES;
use crate::security::OP_TOKEN_CONTEXT;
use crate::security::cipher::CredentialCipher;
use crate::security::crypto::hmac_token_hash;
use crate::security::jwe::JweRequestProtector;

#[derive(Clone)]
pub struct AppState {
    #[cfg(unix)]
    pub(crate) database_tabs: crate::modules::database_workspace::Registry,
    #[cfg(unix)]
    pub(crate) file_uploads: crate::modules::remote_files::Registry,
    /// 仅经过 UID 和签名校验的录像执行面可以刷新存活时间。
    pub recordings_heartbeat_ms: Arc<std::sync::atomic::AtomicI64>,
    pub config: Arc<AppConfig>,
    pub data_access: DataAccess,
    pub runtime_limits: RuntimeLimits,
    /// Symmetric cipher for device credential secrets, keyed from `backend.security.credentialSecret`.
    pub credential_cipher: Arc<CredentialCipher>,
    /// JWE 解密、业务绑定与重放拒绝边界；仅 HTTP 中间件调用。
    pub jwe_request_protector: Arc<JweRequestProtector>,
    /// 仅发送已持久化投影的租户与 ID，订阅者按自身设备可见范围校验。
    pub alert_broadcast: Arc<broadcast::Sender<AlertChange>>,
    pub idcl_event_broadcast: Arc<broadcast::Sender<crate::domain::idcl::IdclEvent>>,
    pub started_at: OffsetDateTime,
}

#[derive(Clone)]
pub struct RuntimeLimits {
    pub worker_threads: u16,
    pub max_blocking_threads: u16,
    pub postgres_pool_max_connections: u32,
    pub postgres_pool_min_connections: u32,
    pub audit_queue_size: usize,
    pub cleanup_interval_seconds: u64,
    pub plugin_health_interval_seconds: u64,
}

impl RuntimeLimits {
    fn from_config(config: &AppConfig) -> Self {
        Self {
            worker_threads: config.backend.runtime.worker_threads,
            max_blocking_threads: config.backend.runtime.max_blocking_threads,
            postgres_pool_max_connections: config.database.pool.effective_max_connections(),
            postgres_pool_min_connections: config.database.pool.effective_min_connections(),
            audit_queue_size: config.backend.tasks.audit_queue_size,
            cleanup_interval_seconds: config.backend.tasks.cleanup_interval_seconds,
            plugin_health_interval_seconds: config.backend.tasks.plugin_health_interval_seconds,
        }
    }
}

impl AppState {
    pub async fn from_config(config: AppConfig) -> anyhow::Result<Self> {
        config.recordings_manager.policy.validate()?;
        if !(1..=64).contains(&config.recordings_manager.max_threads)
            || !(1..=1024).contains(&config.recordings_manager.max_queued_jobs)
        {
            anyhow::bail!("录像执行面资源预算无效");
        }
        validate_backend_listener(&config)?;
        validate_http_config(&config)?;
        validate_production_secrets(&config)?;
        if config.backend.session.op_token_ttl_seconds == 0 {
            anyhow::bail!("session opTokenTtlSeconds must be positive");
        }
        hmac_token_hash(
            &config.backend.session.op_token_secret,
            OP_TOKEN_CONTEXT,
            "startup-check",
        )?;
        hmac_token_hash(
            &config.backend.session.playback_token_secret,
            crate::security::PLAYBACK_TOKEN_CONTEXT,
            "startup-check",
        )?;
        validate_session_security(&config)?;
        validate_cors_config(&config)?;
        // FIX-12：把 StorageExecutor 调用密钥注入签名模块。此处**必须**成功——若缺失，
        // 所有 StorageExecutor 管理请求都无法签名，执行面会 fail-closed 拒绝，
        // 反而比启动期报错更晚暴露。故在构造期 fail-fast。
        crate::service::storage_executor::set_hmac_secret(&config.storage_executor.hmac_secret)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        crate::service::storage_executor::set_socket_path(&config.storage_executor.socket_path)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        // FIX-12 第 2 步：SNMP 执行面调用密钥，同样在构造期 fail-fast。
        crate::plugin::snmp_executor::set_hmac_secret(
            &config.plugins.snmp_watcher.api.executor_hmac_secret,
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
        let data_access = DataAccess::new(&config)?;
        let runtime_limits = RuntimeLimits::from_config(&config);

        // Build the credential cipher once from the configured secret; fail startup if the key
        // material is too weak so credential encryption can never silently degrade.
        let credential_cipher = CredentialCipher::from_secret(
            &config.backend.security.credential_secret,
        )
        .map_err(|error| anyhow::anyhow!("failed to initialize credential cipher: {error}"))?;
        let jwe_request_protector =
            JweRequestProtector::from_config(&config.backend.jwe).map_err(|error| {
                anyhow::anyhow!("failed to initialize JWE request protector: {error}")
            })?;

        // Shared broadcaster for the alert live stream; capacity = 256 keeps recent alerts in-flight
        // without unbounded memory. Older alerts stay in postgres; the /records endpoint shows history.
        let (alert_broadcast, _) = broadcast::channel::<AlertChange>(256);
        let (idcl_event_broadcast, _) = broadcast::channel::<crate::domain::idcl::IdclEvent>(256);

        Ok(Self {
            #[cfg(unix)]
            database_tabs: Default::default(),
            #[cfg(unix)]
            file_uploads: Default::default(),
            recordings_heartbeat_ms: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            credential_cipher: Arc::new(credential_cipher),
            jwe_request_protector: Arc::new(jwe_request_protector),
            alert_broadcast: Arc::new(alert_broadcast),
            idcl_event_broadcast: Arc::new(idcl_event_broadcast),
            config: Arc::new(config),
            data_access,
            runtime_limits,
            started_at: OffsetDateTime::now_utc(),
        })
    }

    pub fn bind_addr(&self) -> anyhow::Result<SocketAddr> {
        let server = &self.config.backend.server;
        Ok(SocketAddr::new(server.host_ip()?, server.port))
    }

    pub fn publish_idcl_event(&self, event: crate::domain::idcl::IdclEvent) {
        let _ = self.idcl_event_broadcast.send(event);
    }
}

fn validate_backend_listener(config: &AppConfig) -> anyhow::Result<()> {
    let host = config.backend.server.host_ip().map_err(|error| {
        anyhow::anyhow!("backend.server.host must be a valid IP address: {error}")
    })?;
    if !host.is_loopback() {
        anyhow::bail!(
            "backend.server.host must be a loopback address because Nginx and ADMS_RDaemon are deployed on the same host"
        );
    }
    if config.backend.server.port == 0 {
        anyhow::bail!("backend.server.port must be positive");
    }
    Ok(())
}

fn validate_http_config(config: &AppConfig) -> anyhow::Result<()> {
    /// 应用层允许的绝对上传上限（500 MiB）。`backend.http.uploadBodyLimitBytes` 只能在这个
    /// 范围内取值；反代模板中的 `MAX_UPLOAD_BODY_BYTES` 必须与它保持一致。
    const ABSOLUTE_MAX_UPLOAD_BODY_BYTES: usize = 500 * 1024 * 1024;
    let http = &config.backend.http;
    if http.request_timeout_seconds == 0 || http.request_timeout_seconds > 300 {
        anyhow::bail!("backend.http.requestTimeoutSeconds must be between 1 and 300");
    }
    if http.readiness_timeout_seconds == 0
        || http.readiness_timeout_seconds > 30
        || http.readiness_timeout_seconds > http.request_timeout_seconds
    {
        anyhow::bail!(
            "backend.http.readinessTimeoutSeconds must be between 1 and 30 and not exceed requestTimeoutSeconds"
        );
    }
    if http.json_body_limit_bytes == 0 {
        anyhow::bail!("backend.http.jsonBodyLimitBytes must be positive");
    }
    if http.upload_body_limit_bytes < http.json_body_limit_bytes
        || http.upload_body_limit_bytes > ABSOLUTE_MAX_UPLOAD_BODY_BYTES
    {
        anyhow::bail!(
            "backend.http.uploadBodyLimitBytes must be at least jsonBodyLimitBytes and not exceed 500 MiB"
        );
    }

    // 文件限额不超过 HTTP 上传限额；路由还在此限额内为 multipart 字段预留空间。
    let logo = &config.backend.uploads.logo;
    if logo.max_bytes == 0 || logo.max_bytes > http.upload_body_limit_bytes {
        anyhow::bail!(
            "backend.uploads.logo.maxBytes must be positive and not exceed uploadBodyLimitBytes"
        );
    }
    if logo.allowed_mime_types.is_empty() {
        anyhow::bail!("backend.uploads.logo.allowedMimeTypes must not be empty");
    }
    // 头像路由使用同一套上限规则（见 modules::user_center::routes）；两条上传路径都必须
    // 被启动期校验覆盖，否则头像的 multipart 上限会绕过应用绝对上限。
    let avatar = &config.backend.uploads.avatar;
    if avatar.max_bytes == 0
        || avatar.max_bytes > crate::config::MAX_AVATAR_FILE_BYTES
        || avatar
            .max_bytes
            .saturating_add(crate::config::AVATAR_MULTIPART_OVERHEAD_BYTES)
            > http.upload_body_limit_bytes
    {
        anyhow::bail!(
            "backend.uploads.avatar.maxBytes must be positive, at most 1.2 MiB, and fit uploadBodyLimitBytes with multipart overhead"
        );
    }
    if avatar.allowed_mime_types.is_empty() {
        anyhow::bail!("backend.uploads.avatar.allowedMimeTypes must not be empty");
    }
    Ok(())
}

/// Rejects development-only secret defaults and short secrets outside the `dev` environment.
///
/// Contract:
/// - No-op when `app.env == "dev"`; the shipped `conf.yml` uses dev defaults for local work.
/// - For any non-dev environment, every session/token/captcha secret must be overridden away
///   from its shipped `dev-only-...` default and be at least `MIN_SECRET_BYTES` long.
/// - Fail-closed: a single offending secret aborts startup so production never runs on a
///   predictable HMAC key.
fn validate_production_secrets(config: &AppConfig) -> anyhow::Result<()> {
    if config.app.env == "dev" {
        return Ok(());
    }

    let session = &config.backend.session;
    let checks = [
        (
            "backend.session.sessionSecret",
            session.session_secret.as_str(),
            DEV_ONLY_SESSION_SECRET,
        ),
        (
            "backend.session.opTokenSecret",
            session.op_token_secret.as_str(),
            DEV_ONLY_OP_TOKEN_SECRET,
        ),
        (
            "backend.session.playbackTokenSecret",
            session.playback_token_secret.as_str(),
            DEV_ONLY_PLAYBACK_TOKEN_SECRET,
        ),
        (
            "backend.auth.captcha.secret",
            config.backend.auth.captcha.secret.as_str(),
            DEV_ONLY_CAPTCHA_SECRET,
        ),
        (
            "backend.security.credentialSecret",
            config.backend.security.credential_secret.as_str(),
            DEV_ONLY_CREDENTIAL_SECRET,
        ),
    ];

    for &(field, value, dev_default) in &checks {
        if value == dev_default {
            anyhow::bail!(
                "{field} still uses the development default; set a unique secret before running outside the dev environment"
            );
        }
        if value.len() < MIN_SECRET_BYTES {
            anyhow::bail!("{field} must be at least {MIN_SECRET_BYTES} bytes");
        }
    }

    for (index, (field, value, _)) in checks.iter().enumerate() {
        for (other_field, other_value, _) in checks.iter().skip(index + 1) {
            if value == other_value {
                anyhow::bail!("{field} and {other_field} must use different secrets");
            }
        }
    }

    Ok(())
}

fn validate_session_security(config: &AppConfig) -> anyhow::Result<()> {
    if config.backend.session.cookie_name == crate::service::auth::CSRF_COOKIE {
        anyhow::bail!("backend.session.cookieName cannot use the CSRF cookie name");
    }
    if !config.backend.session.secure {
        anyhow::bail!("backend.session.secure must be true when HTTPS is terminated by Nginx");
    }
    if !config.backend.session.http_only {
        anyhow::bail!("backend.session.httpOnly must be true");
    }
    Ok(())
}

fn validate_cors_config(config: &AppConfig) -> anyhow::Result<()> {
    let cors = &config.backend.cors;
    if !cors.enabled {
        return Ok(());
    }

    if cors.allowed_origins.is_empty() {
        anyhow::bail!("backend.cors.allowedOrigins must not be empty when CORS is enabled");
    }
    for origin in &cors.allowed_origins {
        validate_cors_origin(origin, config.backend.session.secure)?;
    }

    if cors.allowed_methods.is_empty() {
        anyhow::bail!("backend.cors.allowedMethods must not be empty when CORS is enabled");
    }
    for method in &cors.allowed_methods {
        method.parse::<Method>().map_err(|error| {
            anyhow::anyhow!("invalid backend.cors.allowedMethods entry: {error}")
        })?;
    }

    if cors.allowed_headers.is_empty() {
        anyhow::bail!("backend.cors.allowedHeaders must not be empty when CORS is enabled");
    }
    for header in &cors.allowed_headers {
        HeaderName::from_bytes(header.trim().as_bytes()).map_err(|error| {
            anyhow::anyhow!("invalid backend.cors.allowedHeaders entry: {error}")
        })?;
    }
    for header in &cors.exposed_headers {
        HeaderName::from_bytes(header.trim().as_bytes()).map_err(|error| {
            anyhow::anyhow!("invalid backend.cors.exposedHeaders entry: {error}")
        })?;
    }

    Ok(())
}

fn validate_cors_origin(origin: &str, require_secure_origin: bool) -> anyhow::Result<()> {
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        anyhow::bail!("backend.cors.allowedOrigins must not contain empty entries");
    }
    if trimmed != origin {
        anyhow::bail!(
            "backend.cors.allowedOrigins entries must not contain leading or trailing whitespace"
        );
    }
    if trimmed == "*" {
        anyhow::bail!("backend.cors.allowedOrigins must not use wildcard origins");
    }
    if require_secure_origin && !trimmed.starts_with("https://") {
        anyhow::bail!(
            "backend.cors.allowedOrigins must use https:// when secure session cookies are enabled"
        );
    }
    let Some(authority) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    else {
        anyhow::bail!("backend.cors.allowedOrigins entries must start with http:// or https://");
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
    {
        anyhow::bail!("backend.cors.allowedOrigins entries must be origins, not full URLs");
    }
    HeaderValue::from_str(trimmed)
        .map_err(|error| anyhow::anyhow!("invalid backend.cors.allowedOrigins entry: {error}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secure_proxy_config() -> AppConfig {
        let mut config: AppConfig = serde_yaml::from_str("{}").expect("default config");
        config.backend.session.secure = true;
        config
    }

    #[test]
    fn nginx_proxy_session_security_is_valid() {
        let config = secure_proxy_config();

        validate_session_security(&config).expect("secure proxy session config");
    }

    #[test]
    fn nginx_proxy_requires_secure_cookie() {
        let mut config = secure_proxy_config();
        config.backend.session.secure = false;

        let error = validate_session_security(&config).expect_err("secure cookie validation");
        assert!(error.to_string().contains("backend.session.secure"));
    }

    #[test]
    fn nginx_proxy_requires_http_only_cookie() {
        let mut config = secure_proxy_config();
        config.backend.session.http_only = false;

        let error = validate_session_security(&config).expect_err("http-only cookie validation");
        assert!(error.to_string().contains("backend.session.httpOnly"));
    }

    #[test]
    fn nginx_proxy_requires_loopback_listener() {
        let mut config = secure_proxy_config();
        config.backend.server.host = "0.0.0.0".to_string();

        let error = validate_backend_listener(&config).expect_err("loopback listener validation");
        assert!(error.to_string().contains("loopback"));
    }

    #[test]
    fn rejects_upload_limit_above_500_mib() {
        let mut config = secure_proxy_config();
        config.backend.http.upload_body_limit_bytes = 500 * 1024 * 1024 + 1;

        let error = validate_http_config(&config).expect_err("upload size validation");
        assert!(error.to_string().contains("500 MiB"));
    }

    #[test]
    fn logo_limit_must_be_positive_and_within_upload_ceiling() {
        let mut config = secure_proxy_config();
        let ceiling = config.backend.http.upload_body_limit_bytes;
        for max_bytes in [0, ceiling + 1] {
            config.backend.uploads.logo.max_bytes = max_bytes;
            let error = validate_http_config(&config).expect_err("拒绝无效 logo 限额");
            assert!(error.to_string().contains("backend.uploads.logo.maxBytes"));
        }
        for max_bytes in [1, ceiling] {
            config.backend.uploads.logo.max_bytes = max_bytes;
            validate_http_config(&config).expect("允许边界内的 logo 限额");
        }
    }

    #[test]
    fn avatar_limit_must_be_positive_and_within_upload_ceiling() {
        let mut config = secure_proxy_config();
        let ceiling = crate::config::MAX_AVATAR_FILE_BYTES;
        for max_bytes in [0, ceiling + 1] {
            config.backend.uploads.avatar.max_bytes = max_bytes;
            let error = validate_http_config(&config).expect_err("拒绝无效头像限额");
            assert!(
                error
                    .to_string()
                    .contains("backend.uploads.avatar.maxBytes")
            );
        }
        for max_bytes in [1, ceiling] {
            config.backend.uploads.avatar.max_bytes = max_bytes;
            validate_http_config(&config).expect("允许边界内的头像限额");
        }
        config.backend.http.upload_body_limit_bytes = ceiling;
        assert!(validate_http_config(&config).is_err());
    }

    /// 头像与 Logo 共用 `ImageUploadSection`，但**默认值必须不同**——
    /// 若头像沿用该类型的 `Default`，它会拿到 Logo 的 `/api/v1/public/assets/logo`，
    /// 使前端头像 URL 指向站点 Logo。这条断言把该陷阱固定下来。
    #[test]
    fn avatar_defaults_do_not_reuse_logo_public_url() {
        let uploads = secure_proxy_config().backend.uploads;
        assert_eq!(uploads.logo.public_base_url, "/api/v1/public/assets/logo");
        assert_eq!(uploads.avatar.public_base_url, "/api/v1/user-center/avatar");
        assert_ne!(uploads.avatar.public_base_url, uploads.logo.public_base_url);
        assert!(!uploads.avatar.allowed_mime_types.is_empty());
        // 两条上传路径都不得放行 SVG（否则构成图片内嵌脚本的存储型 XSS）。
        for policy in [&uploads.logo, &uploads.avatar] {
            assert!(
                !policy
                    .allowed_mime_types
                    .iter()
                    .any(|mime| mime.eq_ignore_ascii_case("image/svg+xml")),
                "上传白名单不得包含 SVG"
            );
        }
    }

    #[test]
    fn rejects_unbounded_http_timeout() {
        let mut config = secure_proxy_config();
        config.backend.http.request_timeout_seconds = 301;

        let error = validate_http_config(&config).expect_err("request timeout validation");
        assert!(error.to_string().contains("between 1 and 300"));
    }

    #[test]
    fn cors_config_accepts_explicit_https_origins() {
        let mut config = secure_proxy_config();
        config.backend.cors.enabled = true;
        config.backend.cors.allowed_origins = vec!["https://127.0.0.1:5173".to_string()];

        validate_cors_config(&config).expect("cors config");
    }

    #[test]
    fn cors_config_rejects_wildcard_origins() {
        let mut config = secure_proxy_config();
        config.backend.cors.enabled = true;
        config.backend.cors.allowed_origins = vec!["*".to_string()];

        let error = validate_cors_config(&config).expect_err("wildcard origin validation");
        assert!(error.to_string().contains("wildcard"));
    }

    #[test]
    fn dev_environment_allows_default_secrets() {
        let config = secure_proxy_config();
        assert_eq!(config.app.env, "dev");

        validate_production_secrets(&config).expect("dev environment keeps default secrets");
    }

    #[test]
    fn production_rejects_default_session_secret() {
        let mut config = secure_proxy_config();
        config.app.env = "prod".to_string();
        // Give every other secret a valid unique value so only sessionSecret trips the guard.
        config.backend.session.op_token_secret =
            "prod-op-token-secret-value-32-bytes-minimum".to_string();
        config.backend.session.playback_token_secret =
            "prod-playback-token-secret-value-32-bytes".to_string();
        config.backend.auth.captcha.secret =
            "prod-captcha-secret-value-32-bytes-minimum".to_string();

        let error =
            validate_production_secrets(&config).expect_err("default session secret must fail");
        assert!(error.to_string().contains("backend.session.sessionSecret"));
    }

    #[test]
    fn production_rejects_short_secret() {
        let mut config = secure_proxy_config();
        config.app.env = "prod".to_string();
        config.backend.session.session_secret = "too-short".to_string();
        config.backend.session.op_token_secret =
            "prod-op-token-secret-value-32-bytes-minimum".to_string();
        config.backend.session.playback_token_secret =
            "prod-playback-token-secret-value-32-bytes".to_string();
        config.backend.auth.captcha.secret =
            "prod-captcha-secret-value-32-bytes-minimum".to_string();

        let error = validate_production_secrets(&config).expect_err("short secret must fail");
        assert!(error.to_string().contains("at least"));
    }

    #[test]
    fn production_rejects_default_credential_secret() {
        let mut config = secure_proxy_config();
        config.app.env = "prod".to_string();
        config.backend.session.session_secret =
            "prod-session-secret-value-32-bytes-minimum".to_string();
        config.backend.session.op_token_secret =
            "prod-op-token-secret-value-32-bytes-minimum".to_string();
        config.backend.session.playback_token_secret =
            "prod-playback-token-secret-value-32-bytes".to_string();
        config.backend.auth.captcha.secret =
            "prod-captcha-secret-value-32-bytes-minimum".to_string();
        // credential_secret left at its dev default should trip the guard.

        let error =
            validate_production_secrets(&config).expect_err("default credential secret must fail");
        assert!(
            error
                .to_string()
                .contains("backend.security.credentialSecret")
        );
    }

    #[test]
    fn production_accepts_unique_strong_secrets() {
        let mut config = secure_proxy_config();
        config.app.env = "prod".to_string();
        config.backend.session.session_secret =
            "prod-session-secret-value-32-bytes-minimum".to_string();
        config.backend.session.op_token_secret =
            "prod-op-token-secret-value-32-bytes-minimum".to_string();
        config.backend.session.playback_token_secret =
            "prod-playback-token-secret-value-32-bytes".to_string();
        config.backend.auth.captcha.secret =
            "prod-captcha-secret-value-32-bytes-minimum".to_string();
        config.backend.security.credential_secret =
            "prod-credential-secret-value-32-bytes-minimum".to_string();

        validate_production_secrets(&config).expect("unique strong secrets pass");
    }

    #[test]
    fn production_rejects_reused_playback_secret() {
        let mut config = secure_proxy_config();
        config.app.env = "prod".to_string();
        config.backend.session.session_secret =
            "prod-session-secret-value-32-bytes-minimum".to_string();
        config.backend.session.op_token_secret =
            "prod-op-token-secret-value-32-bytes-minimum".to_string();
        config.backend.session.playback_token_secret =
            config.backend.session.op_token_secret.clone();
        config.backend.auth.captcha.secret =
            "prod-captcha-secret-value-32-bytes-minimum".to_string();
        config.backend.security.credential_secret =
            "prod-credential-secret-value-32-bytes-minimum".to_string();

        let error = validate_production_secrets(&config)
            .expect_err("playback secret reuse must fail closed");
        assert!(error.to_string().contains("must use different secrets"));
    }

    #[test]
    fn cors_config_rejects_http_origins_with_secure_cookies() {
        let mut config = secure_proxy_config();
        config.backend.cors.enabled = true;
        config.backend.cors.allowed_origins = vec!["http://127.0.0.1:5173".to_string()];

        let error = validate_cors_config(&config).expect_err("http origin validation");
        assert!(error.to_string().contains("https://"));
    }
}
