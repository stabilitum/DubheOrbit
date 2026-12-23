use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Serialize;
use time::OffsetDateTime;

use crate::response::ApiResponse;
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct HealthView {
    pub status: &'static str,
    pub backend: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ReadinessView {
    pub status: &'static str,
    pub postgres: &'static str,
    pub redis: &'static str,
    pub read_models: &'static str,
    pub identity_executor: &'static str,
    pub auth_executor: &'static str,
    pub idcl_executor: &'static str,
    pub storage_executor: &'static str,
    pub notification_executor: &'static str,
    pub recordings_manager: &'static str,
}

#[derive(Debug, Serialize)]
pub struct RuntimeView {
    pub app_name: String,
    pub app_title: String,
    pub app_version: String,
    pub app_env: String,
    pub backend: &'static str,
    pub profile: String,
    pub api_prefix: String,
    pub postgres_pool_size: u32,
    pub postgres_pool_idle: usize,
    pub postgres_pool_max_connections: u32,
    pub postgres_pool_min_connections: u32,
    pub redis_enabled: bool,
    pub redis_pool_size: usize,
    pub redis_pool_available: usize,
    pub redis_pool_waiting: usize,
    pub redis_pool_max_connections: usize,
    pub redis_max_value_bytes: usize,
    pub http_request_timeout_seconds: u64,
    pub http_json_body_limit_bytes: usize,
    pub http_upload_body_limit_bytes: usize,
    pub http_readiness_timeout_seconds: u64,
    pub runtime_worker_threads: u16,
    pub runtime_max_blocking_threads: u16,
    pub task_audit_queue_size: usize,
    pub task_cleanup_interval_seconds: u64,
    pub task_plugin_health_interval_seconds: u64,
    pub session_cookie_name: String,
    pub session_cookie_secure: bool,
    pub session_cookie_http_only: bool,
    pub session_cookie_same_site: String,
    pub session_main_ttl_seconds: u64,
    pub session_secret_configured: bool,
    pub session_op_token_ttl_seconds: u64,
    pub session_op_token_secret_configured: bool,
    pub session_playback_token_secret_configured: bool,
    pub session_terminal_ticket_ttl_seconds: u64,
    pub session_terminal_session_ttl_seconds: u64,
    pub auth_captcha_enabled: bool,
    pub auth_captcha_length: usize,
    pub auth_captcha_ttl_seconds: u64,
    pub auth_captcha_secret_configured: bool,
    pub auth_login_max_failed_attempts: u32,
    pub auth_login_failure_window_seconds: u64,
    pub auth_login_lock_seconds: u64,
    pub cors_enabled: bool,
    pub cors_allowed_origin_count: usize,
    pub cors_allowed_method_count: usize,
    pub cors_allowed_header_count: usize,
    pub cors_exposed_header_count: usize,
    pub cors_allow_credentials: bool,
    pub cors_max_age_seconds: u64,
    pub plugins_root: String,
    pub uptime_seconds: i64,
    pub modules: Vec<&'static str>,
    pub jwe_enabled: bool,
    pub jwe_active_kid: String,
    pub jwe_public_key_fingerprint: String,
}

pub async fn liveness() -> Json<ApiResponse<HealthView>> {
    Json(ApiResponse::ok(HealthView {
        status: "ok",
        backend: "ADMS_RDaemon",
    }))
}

pub async fn health() -> Json<ApiResponse<HealthView>> {
    liveness().await
}

/// Checks whether mandatory data services can accept work.
///
/// Contract:
/// - PostgreSQL is mandatory and readiness fails closed when it is unavailable.
/// - Disabled Redis is reported separately and does not make the service unready.
/// - Dependency errors are logged without connection strings or driver details.
/// - Checks execute concurrently and each is bounded by the configured readiness timeout.
pub async fn readiness(
    State(state): State<AppState>,
) -> (StatusCode, Json<ApiResponse<ReadinessView>>) {
    let timeout = Duration::from_secs(state.config.backend.http.readiness_timeout_seconds);
    let postgres_check = tokio::time::timeout(timeout, state.data_access.database().ping());
    let redis_enabled = state.data_access.redis().is_enabled();
    let redis_check = async {
        if redis_enabled {
            Some(tokio::time::timeout(timeout, state.data_access.redis().ping()).await)
        } else {
            None
        }
    };
    let auth_client = crate::plugin::identity_executor::IdentityExecutorClient::new(
        state.config.identity_executor.socket_path.clone(),
        state.config.identity_executor.hmac_secret.clone(),
    );
    let auth_check = tokio::time::timeout(timeout, auth_client.health());
    let idcl_client =
        crate::plugin::idcl_executor::IdclExecutorClient::from_config(&state.config.idcl_executor);
    // 就绪探测验证签名和脚本表的读取权限，不取出租户脚本。
    let idcl_check = async {
        let client = idcl_client?;
        tokio::time::timeout(timeout, client.health())
            .await
            .map_err(|_| crate::error::AppError::ServiceUnavailable)?
    };
    let storage_check = tokio::time::timeout(
        timeout,
        tokio::net::UnixStream::connect(&state.config.storage_executor.socket_path),
    );
    let notification_socket = std::env::var("ADMS_NOTIFICATION_SOCKET_PATH")
        .unwrap_or_else(|_| "/run/devicemanage/notification-executor/control.sock".to_string());
    let notification_check = tokio::time::timeout(
        timeout,
        tokio::net::UnixStream::connect(notification_socket),
    );
    let (
        postgres_result,
        redis_result,
        read_models,
        auth_result,
        idcl_result,
        storage_result,
        notification_result,
    ) = tokio::join!(
        postgres_check,
        redis_check,
        crate::service::read_models::readiness(&state),
        auth_check,
        idcl_check,
        storage_check,
        notification_check
    );

    let postgres_ready = matches!(postgres_result, Ok(Ok(())));
    let redis_ready = matches!(redis_result, None | Some(Ok(Ok(()))));
    let auth_ready = matches!(auth_result, Ok(Ok(())));
    let idcl_ready = idcl_result.is_ok();
    let storage_ready = matches!(storage_result, Ok(Ok(_)));
    let notification_ready = matches!(notification_result, Ok(Ok(_)));
    if !postgres_ready {
        tracing::warn!(component = "postgres", "readiness dependency unavailable");
    }
    if !redis_ready {
        tracing::warn!(component = "redis", "readiness dependency unavailable");
    }

    if !auth_ready {
        tracing::warn!(component = "identity_executor", "认证依赖不可用");
    }
    if !idcl_ready {
        tracing::warn!(component = "idcl_executor", "IDCL 执行面不可用");
    }
    if !storage_ready {
        tracing::warn!(component = "storage_executor", "StorageExecutor 不可用");
    }
    if !notification_ready {
        tracing::warn!(
            component = "notification_executor",
            "NotificationExecutor 不可用"
        );
    }
    let recordings_enabled = state.config.recordings_manager.policy.enabled;
    let last_recordings_heartbeat = state
        .recordings_heartbeat_ms
        .load(std::sync::atomic::Ordering::Acquire);
    let recordings_ready = !recordings_enabled
        || (last_recordings_heartbeat > 0
            && crate::time::now_epoch_millis().saturating_sub(last_recordings_heartbeat) < 30000);
    let ready = postgres_ready
        && redis_ready
        && auth_ready
        && idcl_ready
        && recordings_ready
        && storage_ready
        && notification_ready;
    let view = ReadinessView {
        status: if ready { "ready" } else { "unavailable" },
        postgres: if postgres_ready {
            "ready"
        } else {
            "unavailable"
        },
        redis: if !redis_enabled {
            "disabled"
        } else if redis_ready {
            "ready"
        } else {
            "unavailable"
        },
        read_models,
        identity_executor: if auth_ready { "ready" } else { "unavailable" },
        auth_executor: if auth_ready { "ready" } else { "unavailable" },
        idcl_executor: if idcl_ready { "ready" } else { "unavailable" },
        storage_executor: if storage_ready {
            "ready"
        } else {
            "unavailable"
        },
        notification_executor: if notification_ready {
            "ready"
        } else {
            "unavailable"
        },
        recordings_manager: if !recordings_enabled {
            "disabled"
        } else if recordings_ready {
            "ready"
        } else {
            "unavailable"
        },
    };
    if ready {
        (StatusCode::OK, Json(ApiResponse::ok(view)))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiResponse::failure(
                StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                "service dependencies are unavailable",
                view,
            )),
        )
    }
}

pub async fn runtime(State(state): State<AppState>) -> Json<ApiResponse<RuntimeView>> {
    let now = OffsetDateTime::now_utc();
    let postgres_pool_status = state.data_access.database().status();
    let redis_pool_status = state.data_access.redis().status();
    Json(ApiResponse::ok(RuntimeView {
        app_name: state.config.app.name.clone(),
        app_title: state.config.app.title.clone(),
        app_version: state.config.app.version.clone(),
        app_env: state.config.app.env.clone(),
        backend: "ADMS_RDaemon",
        profile: state.config.backend.server.profile.clone(),
        api_prefix: state.config.api_prefix().to_string(),
        postgres_pool_size: postgres_pool_status.size,
        postgres_pool_idle: postgres_pool_status.idle,
        postgres_pool_max_connections: state.runtime_limits.postgres_pool_max_connections,
        postgres_pool_min_connections: state.runtime_limits.postgres_pool_min_connections,
        redis_enabled: state.data_access.redis().is_enabled(),
        redis_pool_size: redis_pool_status.map_or(0, |status| status.size),
        redis_pool_available: redis_pool_status.map_or(0, |status| status.available),
        redis_pool_waiting: redis_pool_status.map_or(0, |status| status.waiting),
        redis_pool_max_connections: redis_pool_status.map_or(0, |status| status.max_size),
        redis_max_value_bytes: state.config.redis.effective_max_value_bytes(),
        http_request_timeout_seconds: state.config.backend.http.request_timeout_seconds,
        http_json_body_limit_bytes: state.config.backend.http.json_body_limit_bytes,
        http_upload_body_limit_bytes: state.config.backend.http.upload_body_limit_bytes,
        http_readiness_timeout_seconds: state.config.backend.http.readiness_timeout_seconds,
        runtime_worker_threads: state.runtime_limits.worker_threads,
        runtime_max_blocking_threads: state.runtime_limits.max_blocking_threads,
        task_audit_queue_size: state.runtime_limits.audit_queue_size,
        task_cleanup_interval_seconds: state.runtime_limits.cleanup_interval_seconds,
        task_plugin_health_interval_seconds: state.runtime_limits.plugin_health_interval_seconds,
        session_cookie_name: state.config.backend.session.cookie_name.clone(),
        session_cookie_secure: state.config.backend.session.secure,
        session_cookie_http_only: state.config.backend.session.http_only,
        session_cookie_same_site: state.config.backend.session.same_site.clone(),
        session_main_ttl_seconds: state.config.backend.session.main_session_ttl_seconds,
        session_secret_configured: !state.config.backend.session.session_secret.is_empty(),
        session_op_token_ttl_seconds: state.config.backend.session.op_token_ttl_seconds,
        session_op_token_secret_configured: !state
            .config
            .backend
            .session
            .op_token_secret
            .is_empty(),
        session_playback_token_secret_configured: !state
            .config
            .backend
            .session
            .playback_token_secret
            .is_empty(),
        session_terminal_ticket_ttl_seconds: state
            .config
            .backend
            .session
            .terminal_ticket_ttl_seconds,
        session_terminal_session_ttl_seconds: state
            .config
            .backend
            .session
            .terminal_session_ttl_seconds,
        auth_captcha_enabled: state.config.backend.auth.captcha.enabled,
        auth_captcha_length: state.config.backend.auth.captcha.length,
        auth_captcha_ttl_seconds: state.config.backend.auth.captcha.ttl_seconds,
        auth_captcha_secret_configured: !state.config.backend.auth.captcha.secret.is_empty(),
        auth_login_max_failed_attempts: state.config.backend.auth.login.max_failed_attempts,
        auth_login_failure_window_seconds: state.config.backend.auth.login.failure_window_seconds,
        auth_login_lock_seconds: state.config.backend.auth.login.lock_seconds,
        cors_enabled: state.config.backend.cors.enabled,
        cors_allowed_origin_count: state.config.backend.cors.allowed_origins.len(),
        cors_allowed_method_count: state.config.backend.cors.allowed_methods.len(),
        cors_allowed_header_count: state.config.backend.cors.allowed_headers.len(),
        cors_exposed_header_count: state.config.backend.cors.exposed_headers.len(),
        cors_allow_credentials: state.config.backend.cors.allow_credentials,
        cors_max_age_seconds: state.config.backend.cors.max_age_seconds,
        plugins_root: state.config.plugins.root.clone(),
        uptime_seconds: (now - state.started_at).whole_seconds(),
        modules: vec![
            "auth", "iam", "users", "assets", "remote", "snmp", "plugins", "audit",
        ],
        jwe_enabled: state.jwe_request_protector.enabled(),
        jwe_active_kid: state.jwe_request_protector.active_kid().to_string(),
        jwe_public_key_fingerprint: state
            .jwe_request_protector
            .public_key_fingerprint()
            .to_string(),
    }))
}
