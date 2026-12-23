use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// 头像文件硬上限为 1.2 MiB；配置只允许收紧，不能越过该边界。
pub const MAX_AVATAR_FILE_BYTES: usize = 1_258_291;
/// 文件限额之外预留 multipart boundary、字段头和一次性操作令牌空间。
pub const AVATAR_MULTIPART_OVERHEAD_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub app: AppSection,
    #[serde(default)]
    pub backend: BackendSection,
    #[serde(default)]
    pub database: DatabaseSection,
    #[serde(default)]
    pub redis: RedisSection,
    #[serde(default, rename = "readRedis")]
    pub read_redis: Option<RedisSection>,
    #[serde(default)]
    pub plugins: PluginsSection,
    #[serde(default, rename = "identityExecutor")]
    pub identity_executor: IdentityExecutorSection,
    #[serde(default, rename = "idclExecutor")]
    pub idcl_executor: IdclExecutorSection,
    #[serde(default, rename = "storageExecutor")]
    pub storage_executor: StorageExecutorSection,
    #[serde(default, rename = "recordingsManager")]
    pub recordings_manager: RecordingsSection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordingsSection {
    pub max_threads: usize,
    pub max_queued_jobs: usize,
    pub hardware_device: Option<String>,
    pub device_allowlist: Vec<String>,
    pub policy: crate::recordings_engine::policy::Policy,
}

impl Default for RecordingsSection {
    fn default() -> Self {
        Self {
            max_threads: 8,
            max_queued_jobs: 64,
            hardware_device: None,
            device_allowlist: Vec::new(),
            policy: Default::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdclExecutorSection {
    #[serde(default = "default_idcl_executor_socket_path", rename = "socketPath")]
    pub socket_path: String,
    #[serde(default = "default_idcl_executor_hmac_secret", rename = "hmacSecret")]
    pub hmac_secret: String,
}

impl Default for IdclExecutorSection {
    fn default() -> Self {
        Self {
            socket_path: default_idcl_executor_socket_path(),
            hmac_secret: default_idcl_executor_hmac_secret(),
        }
    }
}

impl AppConfig {
    pub fn load() -> anyhow::Result<Self> {
        let path = resolve_config_path()?;
        let raw = fs::read_to_string(&path)?;
        let mut config: AppConfig = serde_yaml::from_str(&raw)?;
        config.apply_env_overrides();
        tracing::info!(path = %path.display(), "loaded ADMS configuration");
        Ok(config)
    }

    fn apply_env_overrides(&mut self) {
        if let Ok(host) = std::env::var("ADMS_HOST") {
            self.backend.server.host = host;
        }
        if let Ok(raw_port) = std::env::var("ADMS_PORT")
            && let Ok(port) = raw_port.parse::<u16>()
        {
            self.backend.server.port = port;
        }
        if let Ok(profile) = std::env::var("ADMS_PROFILE") {
            self.backend.server.profile = profile;
        }
    }

    pub fn api_prefix(&self) -> &str {
        self.app.api_prefix.as_str()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppSection {
    #[serde(default = "default_app_name")]
    pub name: String,
    #[serde(default = "default_app_title")]
    pub title: String,
    #[serde(default = "default_app_version")]
    pub version: String,
    #[serde(default = "default_env")]
    pub env: String,
    #[serde(default = "default_api_prefix", rename = "apiPrefix")]
    pub api_prefix: String,
}

impl Default for AppSection {
    fn default() -> Self {
        Self {
            name: default_app_name(),
            title: default_app_title(),
            version: default_app_version(),
            env: default_env(),
            api_prefix: default_api_prefix(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BackendSection {
    #[serde(default)]
    pub server: BackendServerSection,
    #[serde(default)]
    pub http: BackendHttpSection,
    #[serde(default)]
    pub cors: CorsSection,
    #[serde(default)]
    pub runtime: RuntimeSection,
    #[serde(default)]
    pub tasks: TaskSection,
    #[serde(default)]
    pub session: SessionSection,
    #[serde(default)]
    pub auth: AuthSection,
    #[serde(default)]
    pub security: SecuritySection,
    #[serde(default)]
    pub jwe: JweSection,
    #[serde(default)]
    pub uploads: UploadsSection,
}

/// Backend security material not tied to sessions/tokens. Currently holds the symmetric secret
/// used to derive the AES-256-GCM key that encrypts device credential secrets at rest.
#[derive(Debug, Clone, Deserialize)]
pub struct SecuritySection {
    #[serde(default = "default_credential_secret", rename = "credentialSecret")]
    pub credential_secret: String,
}

impl Default for SecuritySection {
    fn default() -> Self {
        Self {
            credential_secret: default_credential_secret(),
        }
    }
}

/// JWE 请求体保护的密钥与时效配置。私钥仅位于部署期生成的共享目录，绝不写入 Release。
#[derive(Debug, Clone, Deserialize)]
pub struct JweSection {
    #[serde(default = "default_jwe_enabled")]
    pub enabled: bool,
    #[serde(default = "default_jwe_active_kid", rename = "activeKid")]
    pub active_kid: String,
    #[serde(default = "default_jwe_private_key_path", rename = "privateKeyPath")]
    pub private_key_path: String,
    #[serde(default = "default_jwe_public_jwk_path", rename = "publicJwkPath")]
    pub public_jwk_path: String,
    #[serde(default, rename = "previousKeys")]
    pub previous_keys: Vec<JwePreviousKeySection>,
    #[serde(default = "default_jwe_max_age_seconds", rename = "maxAgeSeconds")]
    pub max_age_seconds: i64,
    #[serde(
        default = "default_jwe_clock_skew_seconds",
        rename = "clockSkewSeconds"
    )]
    pub clock_skew_seconds: i64,
}

impl Default for JweSection {
    fn default() -> Self {
        Self {
            enabled: default_jwe_enabled(),
            active_kid: default_jwe_active_kid(),
            private_key_path: default_jwe_private_key_path(),
            public_jwk_path: default_jwe_public_jwk_path(),
            previous_keys: Vec::new(),
            max_age_seconds: default_jwe_max_age_seconds(),
            clock_skew_seconds: default_jwe_clock_skew_seconds(),
        }
    }
}

/// 轮换窗口内仍允许解密的旧 JWE 私钥。超过 `expiresAt` 或从配置移除即视为吊销。
#[derive(Debug, Clone, Deserialize)]
pub struct JwePreviousKeySection {
    pub kid: String,
    #[serde(rename = "privateKeyPath")]
    pub private_key_path: String,
    #[serde(rename = "expiresAt")]
    pub expires_at: i64,
}

/// 文件上传配置。文件字节统一交给 StorageExecutor 持久化。
///
/// `logo`（系统自定义）与 `avatar`（用户中心自助头像）共用同一个 `ImageUploadSection` 类型：
/// 两者的策略形状完全一致，且都必须排除 SVG 以避免图片脚本 XSS。刻意**不**各写一份结构，
/// 否则两处安全策略会在后续维护中漂移。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadsSection {
    #[serde(default)]
    pub logo: ImageUploadSection,
    /// 头像的 URL 前缀与 Logo 不同，故不能沿用 `ImageUploadSection` 的 `Default`（那会返回
    /// Logo 的 `/api/v1/public/assets/logo`），必须显式指定头像默认值函数。
    #[serde(default = "default_avatar_upload_section")]
    pub avatar: ImageUploadSection,
}

impl Default for UploadsSection {
    fn default() -> Self {
        Self {
            logo: ImageUploadSection::default(),
            avatar: ImageUploadSection::avatar_default(),
        }
    }
}

fn default_avatar_upload_section() -> ImageUploadSection {
    ImageUploadSection::avatar_default()
}

#[derive(Debug, Clone, Deserialize)]
pub struct IdentityExecutorSection {
    #[serde(
        default = "default_identity_executor_socket_path",
        rename = "socketPath"
    )]
    pub socket_path: String,
    #[serde(
        default = "default_identity_executor_hmac_secret",
        rename = "hmacSecret"
    )]
    pub hmac_secret: String,
    #[serde(default)]
    pub authentication: IdentityExecutorAuthenticationSection,
}

/// IdentityExecutor 的部署源配置。RDaemon 只解析该字段以保持共享 `conf.yml` 的严格结构，
/// 实际并发限制由 preflight 渲染到执行面私有配置后在 IdentityExecutor 内生效。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityExecutorAuthenticationSection {
    #[serde(
        default = "default_identity_executor_password_checks",
        rename = "maxConcurrentPasswordChecks"
    )]
    pub max_concurrent_password_checks: usize,
}

impl Default for IdentityExecutorAuthenticationSection {
    fn default() -> Self {
        Self {
            max_concurrent_password_checks: default_identity_executor_password_checks(),
        }
    }
}

/// StorageExecutor 的受限 Unix IPC 配置（FIX-12）。
///
/// RDaemon 只持有**调用方凭据**用于给每条管理请求签名；socket 路径与执行面一致。
/// 该段此前不存在——Execution 面只靠 `peer_cred`，故 RDaemon 无需任何 secret。
///
/// **刻意不加 `deny_unknown_fields`**：`conf.yml` 的 `storageExecutor` 段由 RDaemon 与
/// preflight 共用，除本结构声明的键之外还有 `database`、`localRoot`——它们只服务 preflight
/// 的渲染。若在此 deny，反序列化会因未知字段而失败、RDaemon **启动即崩溃**。
/// 这与 `IdentityExecutorSection` 的处理一致（同样容忍 `database`）。
#[derive(Debug, Clone, Deserialize)]
pub struct StorageExecutorSection {
    #[serde(
        default = "default_storage_executor_socket_path",
        rename = "socketPath"
    )]
    pub socket_path: String,
    #[serde(
        default = "default_storage_executor_hmac_secret",
        rename = "hmacSecret"
    )]
    pub hmac_secret: String,
}

impl Default for StorageExecutorSection {
    fn default() -> Self {
        Self {
            socket_path: default_storage_executor_socket_path(),
            hmac_secret: default_storage_executor_hmac_secret(),
        }
    }
}

impl Default for IdentityExecutorSection {
    fn default() -> Self {
        Self {
            socket_path: default_identity_executor_socket_path(),
            hmac_secret: default_identity_executor_hmac_secret(),
            authentication: IdentityExecutorAuthenticationSection::default(),
        }
    }
}

/// 图片上传策略（系统 Logo 与用户中心头像共用）。
///
/// 契约：
/// - `public_base_url` 是返回前端的 URL 前缀；响应字节必须由后端授权读取 StorageExecutor，
///   不得暴露任意文件系统路径。
/// - `max_bytes` 限制上传大小，且不得超过 HTTP 上传上限。
/// - `allowed_mime_types` 是服务端白名单，与前端策略保持一致；排除 SVG 以避免图片脚本 XSS。
/// - 判定依据是**内容嗅探**（`sniff_image_mime`）而非文件名扩展名。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageUploadSection {
    #[serde(default = "default_logo_public_base_url", rename = "publicBaseUrl")]
    pub public_base_url: String,
    #[serde(default = "default_logo_max_bytes", rename = "maxBytes")]
    pub max_bytes: usize,
    #[serde(
        default = "default_logo_allowed_mime_types",
        rename = "allowedMimeTypes"
    )]
    pub allowed_mime_types: Vec<String>,
}

/// Logo 与头像的默认值不同（URL 前缀不同），故默认值函数各成一组，但类型共用。
impl Default for ImageUploadSection {
    fn default() -> Self {
        Self {
            public_base_url: default_logo_public_base_url(),
            max_bytes: default_logo_max_bytes(),
            allowed_mime_types: default_logo_allowed_mime_types(),
        }
    }
}

/// 头像上传的默认策略。MIME 白名单与 Logo 相同（同样排除 SVG）。
impl ImageUploadSection {
    pub fn avatar_default() -> Self {
        Self {
            public_base_url: default_avatar_public_base_url(),
            max_bytes: default_avatar_max_bytes(),
            allowed_mime_types: default_avatar_allowed_mime_types(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackendHttpSection {
    #[serde(
        default = "default_http_request_timeout_seconds",
        rename = "requestTimeoutSeconds"
    )]
    pub request_timeout_seconds: u64,
    #[serde(
        default = "default_http_json_body_limit_bytes",
        rename = "jsonBodyLimitBytes"
    )]
    pub json_body_limit_bytes: usize,
    #[serde(
        default = "default_http_upload_body_limit_bytes",
        rename = "uploadBodyLimitBytes"
    )]
    pub upload_body_limit_bytes: usize,
    #[serde(
        default = "default_http_readiness_timeout_seconds",
        rename = "readinessTimeoutSeconds"
    )]
    pub readiness_timeout_seconds: u64,
}

impl Default for BackendHttpSection {
    fn default() -> Self {
        Self {
            request_timeout_seconds: default_http_request_timeout_seconds(),
            json_body_limit_bytes: default_http_json_body_limit_bytes(),
            upload_body_limit_bytes: default_http_upload_body_limit_bytes(),
            readiness_timeout_seconds: default_http_readiness_timeout_seconds(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CorsSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, rename = "allowedOrigins")]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_cors_allowed_methods", rename = "allowedMethods")]
    pub allowed_methods: Vec<String>,
    #[serde(default = "default_cors_allowed_headers", rename = "allowedHeaders")]
    pub allowed_headers: Vec<String>,
    #[serde(default = "default_cors_exposed_headers", rename = "exposedHeaders")]
    pub exposed_headers: Vec<String>,
    #[serde(
        default = "default_cors_allow_credentials",
        rename = "allowCredentials"
    )]
    pub allow_credentials: bool,
    #[serde(default = "default_cors_max_age_seconds", rename = "maxAgeSeconds")]
    pub max_age_seconds: u64,
}

impl Default for CorsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_origins: Vec::new(),
            allowed_methods: default_cors_allowed_methods(),
            allowed_headers: default_cors_allowed_headers(),
            exposed_headers: default_cors_exposed_headers(),
            allow_credentials: default_cors_allow_credentials(),
            max_age_seconds: default_cors_max_age_seconds(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackendServerSection {
    #[serde(default = "default_backend_host")]
    pub host: String,
    #[serde(default = "default_backend_port")]
    pub port: u16,
    #[serde(default = "default_backend_profile")]
    pub profile: String,
}

impl BackendServerSection {
    pub fn host_ip(&self) -> anyhow::Result<IpAddr> {
        Ok(self.host.parse()?)
    }
}

impl Default for BackendServerSection {
    fn default() -> Self {
        Self {
            host: default_backend_host(),
            port: default_backend_port(),
            profile: default_backend_profile(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuntimeSection {
    #[serde(default, rename = "workerThreads")]
    pub worker_threads: u16,
    #[serde(
        default = "default_max_blocking_threads",
        rename = "maxBlockingThreads"
    )]
    pub max_blocking_threads: u16,
}

impl Default for RuntimeSection {
    fn default() -> Self {
        Self {
            worker_threads: 0,
            max_blocking_threads: default_max_blocking_threads(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TaskSection {
    #[serde(default = "default_audit_queue_size", rename = "auditQueueSize")]
    pub audit_queue_size: usize,
    #[serde(
        default = "default_cleanup_interval_seconds",
        rename = "cleanupIntervalSeconds"
    )]
    pub cleanup_interval_seconds: u64,
    #[serde(
        default = "default_plugin_health_interval_seconds",
        rename = "pluginHealthIntervalSeconds"
    )]
    pub plugin_health_interval_seconds: u64,
    #[serde(
        default = "default_snmp_collect_interval_seconds",
        rename = "snmpCollectIntervalSeconds"
    )]
    pub snmp_collect_interval_seconds: u64,
    #[serde(
        default = "default_snmp_alert_interval_seconds",
        rename = "snmpAlertIntervalSeconds"
    )]
    pub snmp_alert_interval_seconds: u64,
    #[serde(
        default = "default_snmp_escalate_interval_seconds",
        rename = "snmpEscalateIntervalSeconds"
    )]
    pub snmp_escalate_interval_seconds: u64,
}

impl Default for TaskSection {
    fn default() -> Self {
        Self {
            audit_queue_size: default_audit_queue_size(),
            cleanup_interval_seconds: default_cleanup_interval_seconds(),
            plugin_health_interval_seconds: default_plugin_health_interval_seconds(),
            snmp_collect_interval_seconds: default_snmp_collect_interval_seconds(),
            snmp_alert_interval_seconds: default_snmp_alert_interval_seconds(),
            snmp_escalate_interval_seconds: default_snmp_escalate_interval_seconds(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSection {
    #[serde(default = "default_session_cookie_name", rename = "cookieName")]
    pub cookie_name: String,
    #[serde(default, rename = "cookieDomain")]
    pub cookie_domain: String,
    #[serde(default = "default_session_cookie_path", rename = "cookiePath")]
    pub cookie_path: String,
    #[serde(default = "default_session_secure")]
    pub secure: bool,
    #[serde(default = "default_session_http_only", rename = "httpOnly")]
    pub http_only: bool,
    #[serde(default = "default_session_same_site", rename = "sameSite")]
    pub same_site: String,
    #[serde(
        default = "default_main_session_ttl_seconds",
        rename = "mainSessionTtlSeconds"
    )]
    pub main_session_ttl_seconds: u64,
    #[serde(default = "default_session_secret", rename = "sessionSecret")]
    pub session_secret: String,
    #[serde(default = "default_op_token_ttl_seconds", rename = "opTokenTtlSeconds")]
    pub op_token_ttl_seconds: u64,
    #[serde(default = "default_op_token_secret", rename = "opTokenSecret")]
    pub op_token_secret: String,
    #[serde(
        default = "default_playback_token_secret",
        rename = "playbackTokenSecret"
    )]
    pub playback_token_secret: String,
    #[serde(
        default = "default_terminal_ticket_ttl_seconds",
        rename = "terminalTicketTtlSeconds"
    )]
    pub terminal_ticket_ttl_seconds: u64,
    #[serde(
        default = "default_terminal_session_ttl_seconds",
        rename = "terminalSessionTtlSeconds"
    )]
    pub terminal_session_ttl_seconds: u64,
    /// Idle window (seconds) after the last recorded activity before a main session lapses. The
    /// effective expiry is `min(now + idle, created_at + mainSessionTtl)`, so this never extends a
    /// session past the absolute `mainSessionTtlSeconds` ceiling.
    #[serde(
        default = "default_session_idle_timeout_seconds",
        rename = "sessionIdleTimeoutSeconds"
    )]
    pub session_idle_timeout_seconds: u64,
    /// When true (default), each activity heartbeat slides the idle window forward (bounded by the
    /// absolute ceiling). When false, `expires_at` stays pinned at `created_at + mainSessionTtl`.
    #[serde(
        default = "default_session_sliding_renewal_enabled",
        rename = "slidingRenewalEnabled"
    )]
    pub sliding_renewal_enabled: bool,
}

impl Default for SessionSection {
    fn default() -> Self {
        Self {
            cookie_name: default_session_cookie_name(),
            cookie_domain: String::new(),
            cookie_path: default_session_cookie_path(),
            secure: default_session_secure(),
            http_only: default_session_http_only(),
            same_site: default_session_same_site(),
            main_session_ttl_seconds: default_main_session_ttl_seconds(),
            session_secret: default_session_secret(),
            op_token_ttl_seconds: default_op_token_ttl_seconds(),
            op_token_secret: default_op_token_secret(),
            playback_token_secret: default_playback_token_secret(),
            terminal_ticket_ttl_seconds: default_terminal_ticket_ttl_seconds(),
            terminal_session_ttl_seconds: default_terminal_session_ttl_seconds(),
            session_idle_timeout_seconds: default_session_idle_timeout_seconds(),
            sliding_renewal_enabled: default_session_sliding_renewal_enabled(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSection {
    #[serde(default)]
    pub captcha: CaptchaSection,
    #[serde(default)]
    pub login: LoginSecuritySection,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CaptchaSection {
    #[serde(default = "default_captcha_enabled")]
    pub enabled: bool,
    #[serde(default = "default_captcha_length")]
    pub length: usize,
    #[serde(default = "default_captcha_ttl_seconds", rename = "ttlSeconds")]
    pub ttl_seconds: u64,
    #[serde(default = "default_captcha_secret")]
    pub secret: String,
}

impl Default for CaptchaSection {
    fn default() -> Self {
        Self {
            enabled: default_captcha_enabled(),
            length: default_captcha_length(),
            ttl_seconds: default_captcha_ttl_seconds(),
            secret: default_captcha_secret(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginSecuritySection {
    #[serde(
        default = "default_login_max_failed_attempts",
        rename = "maxFailedAttempts"
    )]
    pub max_failed_attempts: u32,
    #[serde(
        default = "default_login_failure_window_seconds",
        rename = "failureWindowSeconds"
    )]
    pub failure_window_seconds: u64,
    #[serde(default = "default_login_lock_seconds", rename = "lockSeconds")]
    pub lock_seconds: u64,
}

impl Default for LoginSecuritySection {
    fn default() -> Self {
        Self {
            max_failed_attempts: default_login_max_failed_attempts(),
            failure_window_seconds: default_login_failure_window_seconds(),
            lock_seconds: default_login_lock_seconds(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DatabaseSection {
    #[serde(default)]
    pub postgres: PostgresSection,
    #[serde(default)]
    pub pool: DatabasePoolSection,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PostgresSection {
    #[serde(default = "default_postgres_host")]
    pub host: String,
    #[serde(default = "default_postgres_port")]
    pub port: u16,
    #[serde(default = "default_postgres_database")]
    pub database: String,
    #[serde(default = "default_postgres_username")]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub ssl: PostgresSslSection,
}

impl Default for PostgresSection {
    fn default() -> Self {
        Self {
            host: default_postgres_host(),
            port: default_postgres_port(),
            database: default_postgres_database(),
            username: default_postgres_username(),
            password: String::new(),
            ssl: PostgresSslSection::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PostgresSslSection {
    #[serde(default = "default_postgres_ssl_mode")]
    pub mode: String,
    #[serde(default, rename = "caCertificate")]
    pub ca_certificate: String,
    #[serde(default, rename = "clientCertificate")]
    pub client_certificate: String,
    #[serde(default, rename = "clientKey")]
    pub client_key: String,
}

impl Default for PostgresSslSection {
    fn default() -> Self {
        Self {
            mode: default_postgres_ssl_mode(),
            ca_certificate: String::new(),
            client_certificate: String::new(),
            client_key: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabasePoolSection {
    #[serde(
        default = "default_postgres_pool_max_connections",
        rename = "maxConnections"
    )]
    pub max_connections: u32,
    #[serde(default, rename = "minConnections")]
    pub min_connections: u32,
    #[serde(
        default = "default_postgres_pool_acquire_timeout_seconds",
        rename = "acquireTimeoutSeconds"
    )]
    pub acquire_timeout_seconds: u64,
}

impl DatabasePoolSection {
    pub fn effective_max_connections(&self) -> u32 {
        self.max_connections.max(1)
    }

    pub fn effective_min_connections(&self) -> u32 {
        self.min_connections.min(self.effective_max_connections())
    }

    pub fn effective_acquire_timeout_seconds(&self) -> u64 {
        self.acquire_timeout_seconds.max(1)
    }
}

impl Default for DatabasePoolSection {
    fn default() -> Self {
        Self {
            max_connections: default_postgres_pool_max_connections(),
            min_connections: 0,
            acquire_timeout_seconds: default_postgres_pool_acquire_timeout_seconds(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RedisSection {
    #[serde(default = "default_redis_enabled")]
    pub enabled: bool,
    #[serde(default = "default_redis_host")]
    pub host: String,
    #[serde(default = "default_redis_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub database: u32,
    #[serde(default = "default_redis_key_prefix", rename = "keyPrefix")]
    pub key_prefix: String,
    #[serde(default = "default_redis_max_value_bytes", rename = "maxValueBytes")]
    pub max_value_bytes: usize,
    #[serde(default)]
    pub pool: RedisPoolSection,
}

impl Default for RedisSection {
    fn default() -> Self {
        Self {
            enabled: default_redis_enabled(),
            host: default_redis_host(),
            port: default_redis_port(),
            username: String::new(),
            password: String::new(),
            database: 0,
            key_prefix: default_redis_key_prefix(),
            max_value_bytes: default_redis_max_value_bytes(),
            pool: RedisPoolSection::default(),
        }
    }
}

impl RedisSection {
    pub fn effective_max_value_bytes(&self) -> usize {
        self.max_value_bytes.max(1)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RedisPoolSection {
    #[serde(
        default = "default_redis_pool_max_connections",
        rename = "maxConnections"
    )]
    pub max_connections: usize,
    #[serde(
        default = "default_redis_pool_wait_timeout_millis",
        rename = "waitTimeoutMillis"
    )]
    pub wait_timeout_millis: u64,
    #[serde(
        default = "default_redis_pool_create_timeout_millis",
        rename = "createTimeoutMillis"
    )]
    pub create_timeout_millis: u64,
    #[serde(
        default = "default_redis_pool_recycle_timeout_millis",
        rename = "recycleTimeoutMillis"
    )]
    pub recycle_timeout_millis: u64,
}

impl RedisPoolSection {
    pub fn effective_max_connections(&self) -> usize {
        self.max_connections.max(1)
    }

    pub fn effective_wait_timeout_millis(&self) -> u64 {
        self.wait_timeout_millis.max(1)
    }

    pub fn effective_create_timeout_millis(&self) -> u64 {
        self.create_timeout_millis.max(1)
    }

    pub fn effective_recycle_timeout_millis(&self) -> u64 {
        self.recycle_timeout_millis.max(1)
    }
}

impl Default for RedisPoolSection {
    fn default() -> Self {
        Self {
            max_connections: default_redis_pool_max_connections(),
            wait_timeout_millis: default_redis_pool_wait_timeout_millis(),
            create_timeout_millis: default_redis_pool_create_timeout_millis(),
            recycle_timeout_millis: default_redis_pool_recycle_timeout_millis(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PluginsSection {
    #[serde(default = "default_plugins_root")]
    pub root: String,
    #[serde(default, rename = "baseConnection")]
    pub base_connection: BaseConnectionPluginSection,
    #[serde(default, rename = "snmpWatcher")]
    pub snmp_watcher: SnmpWatcherPluginSection,
}

/// Base-Connection (Guacamole/guacd) plugin hosting config. IPC is a local Unix domain socket
/// carrying the guacd binary protocol; the daemon optionally supervises the `guacd` process.
#[derive(Debug, Clone, Deserialize)]
pub struct BaseConnectionPluginSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_base_connection_path")]
    pub path: String,
    #[serde(default = "default_base_connection_transport")]
    pub transport: String,
    #[serde(default = "default_base_connection_socket_path", rename = "socketPath")]
    pub socket_path: String,
    /// 仅供 Base-Connection Gateway 兑换浏览器 ticket 的私有 RDaemon 控制 socket；不得暴露到
    /// TCP 或返回给浏览器。
    #[serde(
        default = "default_base_connection_control_socket_path",
        rename = "controlSocketPath"
    )]
    pub control_socket_path: String,
    #[serde(default = "default_true", rename = "manageProcess")]
    pub manage_process: bool,
    #[serde(default = "default_base_connection_executable")]
    pub executable: String,
    #[serde(default = "default_base_connection_log_level", rename = "logLevel")]
    pub log_level: String,
    #[serde(
        default = "default_base_connection_startup_timeout_ms",
        rename = "startupTimeoutMs"
    )]
    pub startup_timeout_ms: u64,
    #[serde(
        default = "default_base_connection_connect_timeout_ms",
        rename = "connectTimeoutMs"
    )]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_base_connection_backlog")]
    pub backlog: u32,
    /// 设备测试连接允许访问的私网 CIDR；公网目标仍按现有地址校验规则处理。
    #[serde(default, rename = "testTargetAllowCidrs")]
    pub test_target_allow_cidrs: Vec<String>,
}

impl Default for BaseConnectionPluginSection {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            path: default_base_connection_path(),
            transport: default_base_connection_transport(),
            socket_path: default_base_connection_socket_path(),
            control_socket_path: default_base_connection_control_socket_path(),
            manage_process: default_true(),
            executable: default_base_connection_executable(),
            log_level: default_base_connection_log_level(),
            startup_timeout_ms: default_base_connection_startup_timeout_ms(),
            connect_timeout_ms: default_base_connection_connect_timeout_ms(),
            backlog: default_base_connection_backlog(),
            test_target_allow_cidrs: Vec::new(),
        }
    }
}

/// SNMP-Watcher 执行面托管配置。`api.socketPath` 是承载极小 HTTP 协议的 Unix socket；
/// RDaemon 通过 SNMP executor 提交候选快照并触发 reload，worker 再从 executor 将候选读取
/// 到临时内存。polling/trap/storage/defaults 是向前端公开的全局 runner 模板。
#[derive(Debug, Clone, Deserialize)]
pub struct SnmpWatcherPluginSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub database: SnmpWatcherDatabaseSection,
    #[serde(default = "default_snmp_watcher_path")]
    pub path: String,
    /// When true, the daemon supervises the worker process (spawn on startup, restart on failure,
    /// stop on shutdown). When false, the worker is externally managed and the daemon only probes it.
    #[serde(default = "default_true", rename = "manageProcess")]
    pub manage_process: bool,
    /// Worker executable path, relative to `path` (or absolute). The self-built C worker binary that
    /// serves the control socket. Symmetric with `baseConnection.executable`.
    #[serde(default = "default_snmp_watcher_worker", rename = "worker")]
    pub worker: String,
    /// Bound (ms) for the worker to become reachable on its control socket after spawn.
    #[serde(
        default = "default_snmp_watcher_startup_timeout_ms",
        rename = "startupTimeoutMs"
    )]
    pub startup_timeout_ms: u64,
    #[serde(default)]
    pub polling: SnmpWatcherPollingSection,
    #[serde(default)]
    pub trap: SnmpWatcherTrapSection,
    #[serde(default)]
    pub storage: SnmpWatcherStorageSection,
    #[serde(default)]
    pub api: SnmpWatcherApiSection,
    #[serde(default)]
    pub defaults: SnmpWatcherDefaultsSection,
}

impl Default for SnmpWatcherPluginSection {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            database: SnmpWatcherDatabaseSection::default(),
            path: default_snmp_watcher_path(),
            manage_process: default_true(),
            worker: default_snmp_watcher_worker(),
            startup_timeout_ms: default_snmp_watcher_startup_timeout_ms(),
            polling: SnmpWatcherPollingSection::default(),
            trap: SnmpWatcherTrapSection::default(),
            storage: SnmpWatcherStorageSection::default(),
            api: SnmpWatcherApiSection::default(),
            defaults: SnmpWatcherDefaultsSection::default(),
        }
    }
}

/// SNMP-Watcher 执行面数据库定位信息。
///
/// RDaemon 只解析部署配置，不使用该凭据建立数据库连接；执行面数据库由 SNMP-Watcher
/// 自己持有，控制面通过受限 Unix IPC 交换命令和稳定 ID。
#[derive(Debug, Clone, Deserialize)]
pub struct SnmpWatcherDatabaseSection {
    #[serde(default = "default_postgres_host")]
    pub host: String,
    #[serde(default = "default_postgres_port")]
    pub port: u16,
    #[serde(default = "default_snmp_database")]
    pub database: String,
    #[serde(default = "default_snmp_database_user")]
    pub username: String,
}

impl Default for SnmpWatcherDatabaseSection {
    fn default() -> Self {
        Self {
            host: default_postgres_host(),
            port: default_postgres_port(),
            database: default_snmp_database(),
            username: default_snmp_database_user(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SnmpWatcherPollingSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_snmp_interval_seconds", rename = "intervalSeconds")]
    pub interval_seconds: u32,
    #[serde(default = "default_snmp_timeout_ms", rename = "timeoutMs")]
    pub timeout_ms: u32,
    #[serde(default = "default_snmp_retries")]
    pub retries: u32,
}

impl Default for SnmpWatcherPollingSection {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            interval_seconds: default_snmp_interval_seconds(),
            timeout_ms: default_snmp_timeout_ms(),
            retries: default_snmp_retries(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SnmpWatcherTrapSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_snmp_trap_listen_host", rename = "listenHost")]
    pub listen_host: String,
    #[serde(default = "default_snmp_trap_listen_port", rename = "listenPort")]
    pub listen_port: u16,
}

impl Default for SnmpWatcherTrapSection {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            listen_host: default_snmp_trap_listen_host(),
            listen_port: default_snmp_trap_listen_port(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SnmpWatcherStorageSection {
    #[serde(default = "default_snmp_max_samples", rename = "maxSamples")]
    pub max_samples: u32,
}

impl Default for SnmpWatcherStorageSection {
    fn default() -> Self {
        Self {
            max_samples: default_snmp_max_samples(),
        }
    }
}

/// SNMP-Watcher local control API. The daemon connects to the worker over this Unix domain socket
/// (unified transport with Base-Connection); the legacy loopback host/port are no longer used.
#[derive(Debug, Clone, Deserialize)]
pub struct SnmpWatcherApiSection {
    #[serde(default = "default_snmp_api_socket_path", rename = "socketPath")]
    pub socket_path: String,
    #[serde(
        default = "default_snmp_executor_socket_path",
        rename = "executorSocketPath"
    )]
    pub executor_socket_path: String,
    /// FIX-12 第 2 步：RDaemon → SNMP 执行面控制请求的 HMAC 凭据。
    /// 部署期由 preflight 以 `__GENERATED_SNMP_EXECUTOR_HMAC__` 渲染，
    /// 必须与执行面 `security.callerSecrets["adms-rdaemon"]` 同值。
    #[serde(
        default = "default_snmp_executor_hmac_secret",
        rename = "executorHmacSecret"
    )]
    pub executor_hmac_secret: String,
}

impl Default for SnmpWatcherApiSection {
    fn default() -> Self {
        Self {
            socket_path: default_snmp_api_socket_path(),
            executor_socket_path: default_snmp_executor_socket_path(),
            executor_hmac_secret: default_snmp_executor_hmac_secret(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SnmpWatcherDefaultsSection {
    #[serde(default = "default_snmp_version")]
    pub version: String,
    #[serde(default = "default_snmp_port")]
    pub port: u16,
    #[serde(default, rename = "targetHost")]
    pub target_host: String,
}

impl Default for SnmpWatcherDefaultsSection {
    fn default() -> Self {
        Self {
            version: default_snmp_version(),
            port: default_snmp_port(),
            target_host: String::new(),
        }
    }
}

fn resolve_config_path() -> anyhow::Result<PathBuf> {
    if let Ok(path) = std::env::var("ADMS_CONFIG") {
        return Ok(PathBuf::from(path));
    }

    let candidates = [
        Path::new("conf.yml").to_path_buf(),
        Path::new("../conf.yml").to_path_buf(),
        Path::new("../../conf.yml").to_path_buf(),
    ];

    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| anyhow::anyhow!("conf.yml not found; set ADMS_CONFIG to an explicit path"))
}

fn default_app_name() -> String {
    "AuroraDeviceManage".to_string()
}

fn default_app_title() -> String {
    "DeviceManage".to_string()
}

fn default_app_version() -> String {
    "0.0.1".to_string()
}

fn default_env() -> String {
    "dev".to_string()
}

fn default_api_prefix() -> String {
    "/api/v1".to_string()
}

fn default_backend_host() -> String {
    "127.0.0.1".to_string()
}

fn default_backend_port() -> u16 {
    18085
}

fn default_backend_profile() -> String {
    "sql".to_string()
}

fn default_http_request_timeout_seconds() -> u64 {
    30
}

fn default_http_json_body_limit_bytes() -> usize {
    512 * 1024
}

fn default_http_upload_body_limit_bytes() -> usize {
    500 * 1024 * 1024
}

fn default_http_readiness_timeout_seconds() -> u64 {
    3
}

fn default_jwe_enabled() -> bool {
    true
}

fn default_jwe_active_kid() -> String {
    "__GENERATED_AT_DEPLOY__".to_string()
}

fn default_jwe_private_key_path() -> String {
    "__GENERATED_AT_DEPLOY__".to_string()
}

fn default_jwe_public_jwk_path() -> String {
    "__GENERATED_AT_DEPLOY__".to_string()
}

fn default_jwe_max_age_seconds() -> i64 {
    60
}

fn default_jwe_clock_skew_seconds() -> i64 {
    5
}

fn default_logo_public_base_url() -> String {
    "/api/v1/public/assets/logo".to_string()
}

fn default_logo_max_bytes() -> usize {
    5 * 1024 * 1024
}

fn default_logo_allowed_mime_types() -> Vec<String> {
    ["image/png", "image/jpeg", "image/webp"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn default_avatar_public_base_url() -> String {
    "/api/v1/user-center/avatar".to_string()
}

fn default_avatar_max_bytes() -> usize {
    MAX_AVATAR_FILE_BYTES
}

/// 头像 MIME 白名单与 Logo 相同，同样**排除 SVG**（SVG 可携带脚本，构成存储型 XSS）。
fn default_avatar_allowed_mime_types() -> Vec<String> {
    ["image/png", "image/jpeg", "image/webp"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn default_cors_allowed_methods() -> Vec<String> {
    ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn default_cors_allowed_headers() -> Vec<String> {
    [
        "authorization",
        "content-type",
        "x-authorization-op",
        "x-csrf-token",
        "x-requested-with",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn default_cors_exposed_headers() -> Vec<String> {
    vec!["x-request-id".to_string()]
}

fn default_cors_allow_credentials() -> bool {
    true
}

fn default_cors_max_age_seconds() -> u64 {
    600
}

fn default_max_blocking_threads() -> u16 {
    32
}

fn default_audit_queue_size() -> usize {
    10_000
}

fn default_cleanup_interval_seconds() -> u64 {
    60
}

fn default_plugin_health_interval_seconds() -> u64 {
    10
}

fn default_snmp_collect_interval_seconds() -> u64 {
    30
}

fn default_snmp_alert_interval_seconds() -> u64 {
    30
}

fn default_snmp_escalate_interval_seconds() -> u64 {
    30
}

fn default_session_cookie_name() -> String {
    "DM_MAIN_SESSION".to_string()
}

fn default_session_cookie_path() -> String {
    "/".to_string()
}

fn default_session_secure() -> bool {
    true
}

fn default_session_http_only() -> bool {
    true
}

fn default_session_same_site() -> String {
    "Lax".to_string()
}

fn default_main_session_ttl_seconds() -> u64 {
    28_800
}

fn default_session_idle_timeout_seconds() -> u64 {
    1_800
}

fn default_session_sliding_renewal_enabled() -> bool {
    true
}

/// Development-only secret defaults. These are the single source of truth used both by the
/// serde default functions below and by the production startup guard in `state.rs`, which
/// rejects any of these values when `app.env != "dev"`.
pub const DEV_ONLY_SESSION_SECRET: &str =
    "dev-only-main-session-secret-change-before-production-32-bytes";
pub const DEV_ONLY_OP_TOKEN_SECRET: &str =
    "dev-only-op-token-secret-change-before-production-32-bytes";
pub const DEV_ONLY_PLAYBACK_TOKEN_SECRET: &str =
    "dev-only-playback-token-secret-change-before-production-32-bytes";
pub const DEV_ONLY_CAPTCHA_SECRET: &str =
    "dev-only-captcha-secret-change-before-production-32-bytes";
pub const DEV_ONLY_CREDENTIAL_SECRET: &str =
    "dev-only-credential-secret-change-before-production-32-bytes";

fn default_session_secret() -> String {
    DEV_ONLY_SESSION_SECRET.to_string()
}

fn default_op_token_ttl_seconds() -> u64 {
    30
}

fn default_op_token_secret() -> String {
    DEV_ONLY_OP_TOKEN_SECRET.to_string()
}

fn default_playback_token_secret() -> String {
    DEV_ONLY_PLAYBACK_TOKEN_SECRET.to_string()
}

fn default_terminal_ticket_ttl_seconds() -> u64 {
    60
}

fn default_terminal_session_ttl_seconds() -> u64 {
    600
}

fn default_captcha_enabled() -> bool {
    true
}

fn default_captcha_length() -> usize {
    5
}

fn default_captcha_ttl_seconds() -> u64 {
    120
}

fn default_captcha_secret() -> String {
    DEV_ONLY_CAPTCHA_SECRET.to_string()
}

fn default_credential_secret() -> String {
    DEV_ONLY_CREDENTIAL_SECRET.to_string()
}

fn default_login_max_failed_attempts() -> u32 {
    3
}

fn default_login_failure_window_seconds() -> u64 {
    600
}

fn default_login_lock_seconds() -> u64 {
    900
}

fn default_postgres_host() -> String {
    "127.0.0.1".to_string()
}

fn default_postgres_port() -> u16 {
    5432
}

fn default_postgres_database() -> String {
    "device_manage".to_string()
}

fn default_postgres_username() -> String {
    "AuroraDVM_User".to_string()
}

fn default_postgres_ssl_mode() -> String {
    "disabled".to_string()
}

fn default_postgres_pool_max_connections() -> u32 {
    10
}

fn default_postgres_pool_acquire_timeout_seconds() -> u64 {
    10
}

fn default_redis_enabled() -> bool {
    true
}

fn default_redis_host() -> String {
    "127.0.0.1".to_string()
}

fn default_redis_port() -> u16 {
    6379
}

fn default_redis_key_prefix() -> String {
    "adms:v1:".to_string()
}

fn default_redis_max_value_bytes() -> usize {
    1_048_576
}

fn default_redis_pool_max_connections() -> usize {
    16
}

fn default_redis_pool_wait_timeout_millis() -> u64 {
    2_000
}

fn default_redis_pool_create_timeout_millis() -> u64 {
    2_000
}

fn default_redis_pool_recycle_timeout_millis() -> u64 {
    2_000
}

fn default_plugins_root() -> String {
    "./Plugins".to_string()
}

fn default_identity_executor_socket_path() -> String {
    "/run/devicemanage/identity-executor/control.sock".to_string()
}

fn default_identity_executor_hmac_secret() -> String {
    "development-identity-executor-secret-change-on-deploy".to_string()
}

fn default_identity_executor_password_checks() -> usize {
    4
}

fn default_storage_executor_socket_path() -> String {
    "/run/devicemanage/storage-executor/control.sock".to_string()
}

fn default_idcl_executor_socket_path() -> String {
    "/run/devicemanage/idcl-executor/control.sock".to_string()
}

fn default_idcl_executor_hmac_secret() -> String {
    "development-idcl-executor-secret-change-on-deploy".to_string()
}

/// 开发默认值：`deploy` 环境下 `state.rs` 的开发密钥拒绝逻辑会要求它被部署期注入覆盖。
fn default_storage_executor_hmac_secret() -> String {
    "development-storage-executor-secret-change-on-deploy".to_string()
}

fn default_true() -> bool {
    true
}

fn default_base_connection_path() -> String {
    "./Plugins/baseConnection".to_string()
}

fn default_base_connection_transport() -> String {
    "unix".to_string()
}

fn default_base_connection_socket_path() -> String {
    "/run/devicemanage/guacd/guacd.sock".to_string()
}

fn default_base_connection_control_socket_path() -> String {
    "/run/devicemanage/rdaemon/gateway-control.sock".to_string()
}

fn default_base_connection_executable() -> String {
    "guacd".to_string()
}

fn default_base_connection_log_level() -> String {
    "info".to_string()
}

fn default_base_connection_startup_timeout_ms() -> u64 {
    5000
}

fn default_base_connection_connect_timeout_ms() -> u64 {
    60000
}

fn default_base_connection_backlog() -> u32 {
    64
}

fn default_snmp_watcher_path() -> String {
    "./Plugins/snmpWatcher".to_string()
}

fn default_snmp_database() -> String {
    "adms_snmp".to_string()
}

fn default_snmp_database_user() -> String {
    "adms_snmp_app".to_string()
}

fn default_snmp_watcher_worker() -> String {
    "bin/snmp-watcher-worker".to_string()
}

fn default_snmp_watcher_startup_timeout_ms() -> u64 {
    10000
}

fn default_snmp_interval_seconds() -> u32 {
    60
}

fn default_snmp_timeout_ms() -> u32 {
    3000
}

fn default_snmp_retries() -> u32 {
    2
}

fn default_snmp_trap_listen_host() -> String {
    "0.0.0.0".to_string()
}

fn default_snmp_trap_listen_port() -> u16 {
    9162
}

fn default_snmp_max_samples() -> u32 {
    5000
}

fn default_snmp_api_socket_path() -> String {
    "/run/devicemanage/snmp-watcher/worker.sock".to_string()
}

fn default_snmp_executor_socket_path() -> String {
    "/run/devicemanage/snmp-watcher/executor.sock".to_string()
}

/// 开发默认值：`deploy` 环境下应被部署期注入覆盖（与其它执行面 secret 同策略）。
fn default_snmp_executor_hmac_secret() -> String {
    "development-snmp-executor-secret-change-on-deploy".to_string()
}

fn default_snmp_version() -> String {
    "v2c".to_string()
}

fn default_snmp_port() -> u16 {
    161
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_runtime_and_pool_settings_are_stable() {
        let config: AppConfig = serde_yaml::from_str("{}").expect("default config");

        assert_eq!(config.backend.runtime.worker_threads, 0);
        assert_eq!(config.backend.runtime.max_blocking_threads, 32);
        assert_eq!(config.backend.tasks.audit_queue_size, 10_000);
        assert_eq!(config.backend.tasks.cleanup_interval_seconds, 60);
        assert_eq!(config.backend.tasks.plugin_health_interval_seconds, 10);
        assert_eq!(config.backend.server.host, "127.0.0.1");
        assert_eq!(config.backend.http.request_timeout_seconds, 30);
        assert_eq!(config.backend.http.json_body_limit_bytes, 512 * 1024);
        assert_eq!(
            config.backend.http.upload_body_limit_bytes,
            500 * 1024 * 1024
        );
        assert_eq!(config.backend.http.readiness_timeout_seconds, 3);
        assert!(!config.backend.cors.enabled);
        assert!(config.backend.cors.allowed_origins.is_empty());
        assert_eq!(
            config.backend.cors.allowed_methods,
            ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        );
        assert_eq!(
            config.backend.cors.allowed_headers,
            [
                "authorization",
                "content-type",
                "x-authorization-op",
                "x-csrf-token",
                "x-requested-with"
            ]
        );
        assert_eq!(config.backend.cors.exposed_headers, ["x-request-id"]);
        assert!(config.backend.cors.allow_credentials);
        assert_eq!(config.backend.cors.max_age_seconds, 600);
        assert_eq!(config.backend.session.cookie_name, "DM_MAIN_SESSION");
        assert_eq!(config.backend.session.cookie_path, "/");
        assert!(config.backend.session.secure);
        assert!(config.backend.session.http_only);
        assert_eq!(config.backend.session.same_site, "Lax");
        assert_eq!(config.backend.session.main_session_ttl_seconds, 28_800);
        assert!(!config.backend.session.session_secret.is_empty());
        assert_eq!(config.backend.session.op_token_ttl_seconds, 30);
        assert!(!config.backend.session.playback_token_secret.is_empty());
        assert_eq!(config.backend.session.terminal_ticket_ttl_seconds, 60);
        assert_eq!(config.backend.session.terminal_session_ttl_seconds, 600);
        assert_eq!(config.backend.session.session_idle_timeout_seconds, 1_800);
        assert!(config.backend.session.sliding_renewal_enabled);
        assert!(config.backend.auth.captcha.enabled);
        assert_eq!(config.backend.auth.captcha.length, 5);
        assert_eq!(config.backend.auth.captcha.ttl_seconds, 120);
        assert!(!config.backend.auth.captcha.secret.is_empty());
        assert_eq!(config.backend.auth.login.max_failed_attempts, 3);
        assert_eq!(config.backend.auth.login.failure_window_seconds, 600);
        assert_eq!(config.backend.auth.login.lock_seconds, 900);
        assert_eq!(config.database.pool.effective_max_connections(), 10);
        assert_eq!(config.database.pool.effective_min_connections(), 0);
        assert_eq!(config.database.pool.effective_acquire_timeout_seconds(), 10);
        assert_eq!(config.database.postgres.ssl.mode, "disabled");
        assert!(config.redis.enabled);
        assert_eq!(config.redis.host, "127.0.0.1");
        assert_eq!(config.redis.port, 6379);
        assert_eq!(config.redis.key_prefix, "adms:v1:");
        assert_eq!(config.redis.max_value_bytes, 1_048_576);
        assert_eq!(config.redis.pool.effective_max_connections(), 16);
        assert_eq!(config.redis.pool.effective_wait_timeout_millis(), 2_000);
        assert_eq!(config.plugins.snmp_watcher.database.database, "adms_snmp");
        assert_eq!(
            config.plugins.snmp_watcher.database.username,
            "adms_snmp_app"
        );
    }

    #[test]
    fn database_pool_settings_are_normalized() {
        let config: AppConfig = serde_yaml::from_str(
            r#"
database:
  pool:
    maxConnections: 0
    minConnections: 99
    acquireTimeoutSeconds: 0
"#,
        )
        .expect("pool config");

        assert_eq!(config.database.pool.effective_max_connections(), 1);
        assert_eq!(config.database.pool.effective_min_connections(), 1);
        assert_eq!(config.database.pool.effective_acquire_timeout_seconds(), 1);
    }

    #[test]
    fn redis_pool_settings_are_normalized() {
        let config: AppConfig = serde_yaml::from_str(
            r#"
redis:
  pool:
    maxConnections: 0
    waitTimeoutMillis: 0
    createTimeoutMillis: 0
    recycleTimeoutMillis: 0
"#,
        )
        .expect("redis pool config");

        assert_eq!(config.redis.pool.effective_max_connections(), 1);
        assert_eq!(config.redis.pool.effective_wait_timeout_millis(), 1);
        assert_eq!(config.redis.pool.effective_create_timeout_millis(), 1);
        assert_eq!(config.redis.pool.effective_recycle_timeout_millis(), 1);
    }

    #[test]
    fn legacy_backend_storage_configuration_is_rejected() {
        let result = serde_yaml::from_str::<AppConfig>(
            r#"
backend:
  storage:
    profiles: {}
"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn legacy_logo_storage_configuration_is_rejected() {
        let result = serde_yaml::from_str::<AppConfig>(
            r#"
backend:
  uploads:
    logo:
      storage: local
      localDir: ./data/uploads/logo
"#,
        );

        assert!(result.is_err());
    }

    /// 仓库内**真实的** `conf.yml` 必须能被 `AppConfig` 反序列化。
    ///
    /// 教训（本测试的由来）：曾给 `StorageExecutorSection` 加 `deny_unknown_fields`，而该段在
    /// `conf.yml` 里还有 `database` / `localRoot`（只服务 preflight 渲染）——反序列化会因未知
    /// 字段失败，**RDaemon 启动即崩溃**。而既有单测只用合成 YAML，CI 完全发现不了。
    /// 这条断言把「发布配置 ↔ 结构体」的一致性钉住。
    #[test]
    fn shipped_conf_yml_deserializes_into_app_config() {
        let path = ["conf.yml", "../conf.yml", "../../conf.yml"]
            .iter()
            .map(std::path::Path::new)
            .find(|candidate| candidate.is_file())
            .expect("仓库内必须存在 conf.yml");
        let raw = std::fs::read_to_string(path).expect("conf.yml 必须可读");

        serde_yaml::from_str::<AppConfig>(&raw)
            .expect("仓库 conf.yml 必须能被 AppConfig 反序列化（含 preflight 专用的额外键）");
    }

    #[test]
    fn executor_sections_tolerate_preflight_only_keys() {
        // 这些段由 RDaemon 与 preflight 共用；preflight 专用的 `database` 等键不得导致失败。
        let raw = r#"
storageExecutor:
  hmacSecret: "storage-secret-for-test"
  database:
    host: "127.0.0.1"
    port: 5432
    database: "adms_storage"
    username: "adms_storage_app"
  localRoot: "/opt/adms/shared/storage-executor/objects"
identityExecutor:
  hmacSecret: "auth-secret-for-test"
  database:
    host: "127.0.0.1"
"#;
        serde_yaml::from_str::<AppConfig>(raw).expect("执行面段必须容忍 preflight 专用键");
    }

    #[test]
    fn legacy_connection_token_secret_is_rejected() {
        let result = serde_yaml::from_str::<AppConfig>(
            r#"
backend:
  session:
    connectionTokenSecret: "legacy-secret-change-before-production-32-bytes"
"#,
        );

        assert!(result.is_err());
    }
}
