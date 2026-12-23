pub mod config;
mod database_catalog;
pub mod device_probe;
mod domain;
pub mod error;
pub mod event_contract;
#[cfg(unix)]
pub mod gateway_tap;
mod http;
pub mod idcl;
pub mod infrastructure;
/// 执行面 IPC 签名信封：RDaemon 控制面与独立 Gateway 数据面共用的唯一构造入口（FIX-12）。
pub mod ipc_signing;
mod modules;
mod plugin;
pub mod recording_contract;
pub mod recording_transport;
#[path = "../../Plugins/recordingsManager/src/engine.rs"]
pub mod recordings_engine;

/// 仅供独立 Base-Connection Gateway 复用的 Guacamole 数据面。
///
/// Gateway 与 RDaemon 使用同一 Rust 包构建为不同进程；这里导出协议编解码和 guacd Unix
/// socket 客户端，不暴露插件托管、会话服务或任何凭据访问能力。
pub mod gateway_protocol {
    pub use crate::plugin::identity_executor::{GatewayTickets, TicketTarget};

    /// 仅在已认证的 Gateway 控制 socket 中传递；由 RDaemon 在兑换成功时生成。
    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ExecutionOwner {
        pub session_id: String,
        pub tenant_id: uuid::Uuid,
        pub actor_id: String,
        pub embedded_files: bool,
    }

    pub use crate::plugin::guac_protocol::{GuacProtocolError, Instruction, encode_instruction};
    pub use crate::plugin::guacd::{GuacdConnection, GuacdConnectionParams};

    /// 浏览器、RDaemon 响应与独立 Gateway 共享的唯一公开 WebSocket 路径。
    pub const PUBLIC_WEBSOCKET_PATH: &str = "/ws/connection";

    /// 对内部增量解码器的最小 Gateway 适配器，避免把其内部方法直接提升为公共 API。
    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Decoder {
        inner: crate::plugin::guac_protocol::Decoder,
    }

    impl Default for Decoder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Decoder {
        pub fn new() -> Self {
            Self {
                inner: crate::plugin::guac_protocol::Decoder::new(),
            }
        }

        pub fn push_bytes(&mut self, chunk: &[u8]) {
            self.inner.push_bytes(chunk);
        }

        pub fn next_instruction(&mut self) -> Result<Option<Instruction>, GuacProtocolError> {
            self.inner.next()
        }

        pub fn validate_state(&self) -> bool {
            self.inner.validate_state()
        }
        pub fn is_complete(&self) -> bool {
            self.inner.is_complete()
        }
    }
}

/// 仅供独立 Base-Connection Gateway 复用的原子生命周期与会话准入状态机。
pub mod gateway_lifecycle;

pub mod idcl_runtime {
    pub use crate::service::idcl_engine::{
        BufferedLog, BufferedNotify, CollectingHost, SandboxHost,
    };
    pub use crate::service::idcl_sandbox_sql;
}

/// 仅供独立 SNMP Executor 复用的权威库持久化类型。
///
/// 该门面只导出 Executor 的 SQL 映射与状态机所需类型，不公开 RDaemon 的其余领域模型、
/// Repository 或服务实现。
pub mod snmp_authority_contract {
    pub use crate::domain::alerts::AlertRecord;
    pub use crate::domain::snmp::{
        DeviceSnmpConfigRecord, SnmpDeviceTargetRecord, SnmpMonitorItemRecord,
        SnmpOidLibraryRecord, SnmpRunnerConfigRecord,
    };
    pub use crate::domain::snmp_action::{ActionDispatchRecord, ActionRuleRecord};
    pub use crate::domain::snmp_trigger::{
        DiagnosisNodataChange, DiagnosisNodataRule, NodataSettlement, TriggerItemSample,
        TriggerOperator, TriggerRuleRecord, TriggerStateRecord,
    };
}

#[path = "../../Plugins/idclExecutor/src/executor.rs"]
pub mod idcl_executor_runtime;

#[path = "../../Plugins/identityExecutor/src/password_policy.rs"]
pub mod password_policy;
mod repository;
mod response;
mod runtime;
mod security;
/// 部署和文档使用与授权中间件相同的访问控制目录。
pub use security::api_catalog;
mod service;
mod state;
mod telemetry;
mod time;

use config::AppConfig;
use state::AppState;

/// Starts ADMS_RDaemon using validated configuration and a dedicated Tokio runtime.
///
/// Contract:
/// - Builds infrastructure pools lazily and never runs initialization or migration scripts.
/// - Binds the configured HTTP listener and waits for an explicit shutdown signal.
/// - Logs operational metadata through the shared structured tracing subscriber.
pub fn start() -> anyhow::Result<()> {
    telemetry::init();

    let config = AppConfig::load()?;
    let runtime_config = config.backend.runtime.clone();
    tracing::info!(
        worker_threads = runtime_config.worker_threads,
        max_blocking_threads = runtime_config.max_blocking_threads,
        "building ADMS_RDaemon Tokio runtime"
    );
    let runtime = runtime::build_runtime(&runtime_config)?;
    runtime.block_on(run(config))
}

async fn run(config: AppConfig) -> anyhow::Result<()> {
    let state = AppState::from_config(config).await?;
    let bind_addr = state.bind_addr()?;

    // Gateway 控制监听仅在本机运行，承载一次性 ticket 兑换和含临时凭据的连接计划；它刻意不属于
    // 对外 HTTP Router。
    plugin::gateway_control::spawn(state.clone());
    service::recordings::spawn(state.clone());
    service::device_probe::spawn(state.clone());

    // Plugin process supervisor: spawns managed plugin workers on startup, probes their health on
    // the plugin health interval, and restarts them with exponential backoff. A watch channel lets
    // the main task ask the supervisor to stop all workers during graceful shutdown.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let supervisor = spawn_plugin_supervisor(state.clone(), shutdown_rx);

    // SNMP 样本采集器从 worker 控制 socket 拉取增量样本并提交给 Executor 权威；该路径不再
    // 写入主库 SNMP 历史。
    spawn_snmp_collector(state.clone());

    // Background SNMP alerter: evaluates trigger rules against the latest samples on a fixed cadence,
    // raising/repeating/resolving alerts (edge-triggered) and broadcasting them to the live stream.
    // Spawned only when the plugin is enabled; errors are logged and swallowed per tick.
    spawn_snmp_alerter(state.clone());

    // Background SNMP action escalator: promotes escalate actions whose scheduled time has arrived
    // into the notification outbox. Spawned only when the plugin is enabled; errors are swallowed.
    spawn_snmp_escalator(state.clone());
    spawn_snmp_notification_dispatcher(state.clone());

    // Background cleanup sweep: purges expired remote sessions and one-time/short-lived tokens so
    // those tables do not grow without bound. Errors are logged and swallowed.
    service::identity_events::spawn(state.clone());
    modules::user_center::spawn_nodata_reconciliation(&state);
    spawn_idcl_event_dispatcher(state.clone());
    spawn_cleanup_task(state.clone());
    service::device_cleanup::spawn(state.clone());
    service::asset_lifecycle::spawn(state.clone());
    service::read_models::spawn(state.clone());

    // PLAN-03：Outbox Worker。默认**关闭**（`ADMS_OUTBOX_WORKER_ENABLED=true` 才启用）——
    // 开启后会立刻开始排空历史积压（可能含数周前无意义的事件），必须在受控窗口观察。
    // 当前投递器为 `UnconfiguredDeliverer`：事件进 RETRY 并留 `no_deliverer` 痕迹，
    // 绝不假成功标记 PUBLISHED（那会静默丢事件）。
    if service::outbox_worker::enabled_from_env() {
        let worker_state = state.clone();
        tokio::spawn(async move {
            service::outbox_worker::run_forever(worker_state, 5).await;
        });
        tracing::info!("Outbox Worker 已启用");
    } else {
        tracing::info!("Outbox Worker 未启用（ADMS_OUTBOX_WORKER_ENABLED 未设置）");
    }

    let app = http::router(state)?;

    tracing::info!(%bind_addr, "starting ADMS RDaemon");
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    // The HTTP server has stopped; ask the supervisor to stop managed workers and wait for it so
    // child processes are not orphaned when the daemon exits.
    let _ = shutdown_tx.send(true);
    if let Some(handle) = supervisor {
        let _ = handle.await;
    }

    Ok(())
}

fn spawn_idcl_event_dispatcher(state: AppState) {
    use tokio::sync::broadcast::error::RecvError;

    let dispatcher = match service::idcl_event_dispatcher::IdclEventDispatcher::new(&state) {
        Ok(dispatcher) => dispatcher,
        Err(error) => {
            tracing::error!(
                error_kind = "idcl_executor_config",
                "IDCL-Executor 配置非法：{error}"
            );
            return;
        }
    };
    let consumer = dispatcher.clone();
    let mut receiver = state.idcl_event_broadcast.subscribe();
    tokio::spawn(async move {
        loop {
            match receiver.recv().await {
                Ok(event) => {
                    if let Err(error) = consumer.run_event(&event).await {
                        tracing::warn!(error_kind = "idcl_dispatch", event_type = %event.event_type, "IDCL 事件分发失败：{error}");
                    }
                }
                Err(RecvError::Lagged(skipped)) => {
                    tracing::warn!(
                        error_kind = "idcl_dispatch",
                        skipped,
                        "IDCL 事件总线滞后，丢弃事件"
                    )
                }
                Err(RecvError::Closed) => break,
            }
        }
    });

    let timers = dispatcher.clone();
    tokio::spawn(async move {
        let mut cursor = None;
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(10));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            if let Err(error) = timers.tick_timers(&mut cursor).await {
                tracing::warn!(
                    error_kind = "idcl_timer_list",
                    "无法读取定时任务租户：{error}"
                );
            }
        }
    });
    let gc = dispatcher;
    let interval_seconds = state.runtime_limits.cleanup_interval_seconds.max(1);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            if let Err(error) = gc.purge_expired(time::now_epoch_millis()).await {
                tracing::warn!(error_kind = "idcl_gc", "IDCL 保留期清理失败：{error}");
            }
        }
    });
}

/// Spawns the periodic SNMP sample collector when the SNMP-Watcher plugin is enabled. The task
/// ticks on `backend.tasks.snmpCollectIntervalSeconds`; each tick failure is logged and swallowed
/// so transient worker unavailability never tears down the daemon.
fn spawn_snmp_collector(state: AppState) {
    let snmp = &state.config.plugins.snmp_watcher;
    if !snmp.enabled {
        tracing::info!("SNMP-Watcher disabled; sample collector not started");
        return;
    }
    let interval_seconds = state
        .config
        .backend
        .tasks
        .snmp_collect_interval_seconds
        .max(1);
    let sample_limit = state
        .config
        .plugins
        .snmp_watcher
        .storage
        .max_samples
        .clamp(1, 1000);

    tokio::spawn(async move {
        let service = service::snmp::SnmpService::new(state);
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Highest worker sample sequence already ingested. Held in the task rather than persisted:
        // restarting from 0 only re-reads the retained tail, which the (item_id, checked_at) unique
        // key collapses, so no schema change is needed to avoid duplicate rows.
        let mut cursor = 0_u64;
        loop {
            ticker.tick().await;
            if let Err(error) = service.renew_active_credential_leases().await {
                tracing::warn!(
                    error_kind = "snmp_credential_lease",
                    "SNMP 凭据租约续期失败，worker 将按 fail-closed 策略停止受影响目标：{error}"
                );
            }
            match service.collect_samples(cursor, sample_limit).await {
                Ok(collection) if collection.inserted > 0 => {
                    cursor = collection.cursor;
                    tracing::debug!(
                        inserted = collection.inserted,
                        cursor,
                        "已将 SNMP 样本提交到 Executor 权威库"
                    );
                }
                Ok(collection) => cursor = collection.cursor,
                Err(error) => {
                    tracing::warn!(
                        error_kind = "snmp_collect",
                        "SNMP sample collection tick failed: {error}"
                    );
                }
            }
        }
    });
}

/// Spawns the periodic SNMP trigger alerter when the SNMP-Watcher plugin is enabled. The task ticks
/// on `backend.tasks.snmpAlertIntervalSeconds`; each tick evaluates all enabled trigger rules and
/// applies the edge-triggered alert state machine. Tick failures are logged and swallowed so a
/// transient database hiccup never tears down the daemon.
fn spawn_snmp_alerter(state: AppState) {
    if !state.config.plugins.snmp_watcher.enabled {
        tracing::info!("SNMP-Watcher disabled; trigger alerter not started");
        return;
    }
    let interval_seconds = state
        .config
        .backend
        .tasks
        .snmp_alert_interval_seconds
        .max(1);

    tokio::spawn(async move {
        let service = service::snmp_alerter::AlerterService::new(state);
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            match service.evaluate_once().await {
                Ok(stats) if stats.raised + stats.repeated + stats.resolved + stats.errors > 0 => {
                    tracing::debug!(
                        raised = stats.raised,
                        repeated = stats.repeated,
                        resolved = stats.resolved,
                        unchanged = stats.unchanged,
                        errors = stats.errors,
                        "SNMP trigger evaluation tick complete"
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(
                        error_kind = "snmp_alert",
                        "SNMP trigger evaluation tick failed: {error}"
                    );
                }
            }
        }
    });
}

/// Spawns the periodic escalation promoter when the SNMP-Watcher plugin is enabled. The task ticks
/// on `backend.tasks.snmpEscalateIntervalSeconds`; each tick promotes escalate actions whose
/// scheduled time has arrived from `scheduled` to `pending` (the notification outbox). Tick failures
/// are logged and swallowed so a transient database hiccup never tears down the daemon.
fn spawn_snmp_escalator(state: AppState) {
    if !state.config.plugins.snmp_watcher.enabled {
        tracing::info!("SNMP-Watcher disabled; action escalator not started");
        return;
    }
    let interval_seconds = state
        .config
        .backend
        .tasks
        .snmp_escalate_interval_seconds
        .max(1);
    // Cap per-tick promotions so a large backlog is drained gradually rather than in one burst.
    const ESCALATE_BATCH_LIMIT: i64 = 200;

    tokio::spawn(async move {
        let mut dispatcher = service::snmp_action_dispatch::ActionDispatcher::new(&state);
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            match dispatcher
                .promote_due_escalations(ESCALATE_BATCH_LIMIT)
                .await
            {
                Ok(promoted) if promoted > 0 => {
                    tracing::debug!(promoted, "SNMP action escalation tick complete");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(
                        error_kind = "snmp_escalate",
                        "SNMP action escalation tick failed: {error}"
                    );
                }
            }
        }
    });
}

/// 定期领取 SNMP 动作通知外发件箱并调用独立 NotificationExecutor。外发失败只影响当前
/// 记录：repository 负责指数退避、租约恢复和死信，不能以“绿色但吞掉失败”结束。
fn spawn_snmp_notification_dispatcher(state: AppState) {
    if !state.config.plugins.snmp_watcher.enabled {
        tracing::info!("SNMP-Watcher disabled; notification dispatcher not started");
        return;
    }
    let interval_seconds = state
        .config
        .backend
        .tasks
        .snmp_escalate_interval_seconds
        .max(1);
    const NOTIFICATION_BATCH_LIMIT: i64 = 100;

    tokio::spawn(async move {
        let mut dispatcher = service::snmp_action_dispatch::ActionDispatcher::new(&state);
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            match dispatcher.deliver_pending(NOTIFICATION_BATCH_LIMIT).await {
                Ok(sent) if sent > 0 => {
                    tracing::debug!(sent, "SNMP notification delivery tick complete");
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(
                    error_kind = "snmp_notification_delivery",
                    "SNMP notification delivery tick failed: {error}"
                ),
            }
        }
    });
}

/// Spawns the plugin process supervisor when at least one plugin is managed.
///
/// Contract:
/// - For each enabled `manageProcess` plugin: spawns the worker on startup, then on each health
///   tick probes it; a missing/exited/unhealthy worker is restarted with exponential backoff. After
///   the retry budget is exhausted the plugin enters `Failed` and is not retried (prevents restart
///   thrashing); operator intervention plus a daemon restart is then required.
/// - On the shutdown signal, sends SIGTERM (then SIGKILL after grace) to every managed worker so no
///   child is orphaned.
/// - Never aborts the daemon: spawn/stop errors are logged and swallowed.
/// - Returns `None` when no plugin is managed (nothing to supervise).
///
/// Only real on Unix; on other hosts worker spawning returns `NotImplemented` and the supervisor
/// simply reports the plugins as down (the worker binaries are Linux-only).
fn spawn_plugin_supervisor(
    state: AppState,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    use plugin::host::{PluginProcess, SupervisionState};

    let hosts = service::plugins::build_hosts(&state.config);
    let managed: Vec<_> = hosts
        .into_iter()
        .filter(|host| host.is_enabled() && host.manages_process())
        .collect();
    if managed.is_empty() {
        tracing::info!("no managed plugins; process supervisor not started");
        return None;
    }

    let interval_seconds = state.runtime_limits.plugin_health_interval_seconds.max(1);
    let grace = std::time::Duration::from_secs(5);

    let handle = tokio::spawn(async move {
        // Per-plugin supervision state and current process handle, indexed alongside `managed`.
        let policy = plugin::host::BackoffPolicy::default();
        let mut states: Vec<SupervisionState> = managed
            .iter()
            .map(|_| SupervisionState::new(policy))
            .collect();
        let mut processes: Vec<Option<PluginProcess>> = managed.iter().map(|_| None).collect();

        // 启动托管的插件。
        for index in 0..managed.len() {
            try_spawn(
                managed[index].as_ref(),
                &mut states[index],
                &mut processes[index],
            )
            .await;
        }

        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    for index in 0..managed.len() {
                        supervise_once(
                            managed[index].as_ref(),
                            &mut states[index],
                            &mut processes[index],
                        )
                        .await;
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        // 退出监督任务前等待托管进程停止。
        for (index, process) in processes.iter_mut().enumerate() {
            if let Some(mut child) = process.take()
                && let Err(error) = child.stop(grace).await
            {
                tracing::warn!(
                    error_kind = "plugin_supervisor",
                    plugin = managed[index].id(),
                    "failed to stop plugin worker: {error}"
                );
            }
        }
    });
    Some(handle)
}

/// Attempts to spawn one plugin worker, updating supervision state accordingly. Spawn failure is
/// treated as a supervision failure (schedules backoff), never crashes the daemon. After a
/// successful spawn it polls health until the worker's startup window elapses.
async fn try_spawn(
    host: &dyn plugin::host::PluginHost,
    state: &mut plugin::host::SupervisionState,
    process: &mut Option<plugin::host::PluginProcess>,
) {
    use plugin::host::PluginHealth;

    let mut child = match plugin::host::PluginProcess::spawn(&host.launch_spec()) {
        Ok(child) => child,
        Err(error) => {
            tracing::warn!(
                error_kind = "plugin_supervisor",
                plugin = host.id(),
                "failed to spawn plugin worker: {error}"
            );
            state.on_failure(std::time::Instant::now());
            return;
        }
    };
    tracing::info!(
        plugin = host.id(),
        pid = child.pid(),
        "spawned plugin worker"
    );
    state.on_spawned();

    // Bounded startup wait: poll health until the startup window elapses so a slow-starting worker
    // is not declared failed prematurely. If the process exits or never becomes healthy in time it
    // is treated as a failure (and stopped) so the backoff loop can retry.
    let deadline = tokio::time::Instant::now() + host.startup_timeout();
    loop {
        if child.has_exited() {
            tracing::warn!(
                error_kind = "plugin_supervisor",
                plugin = host.id(),
                "plugin worker exited during startup"
            );
            state.on_failure(std::time::Instant::now());
            return;
        }
        if matches!(host.health_probe().await, PluginHealth::Healthy) {
            state.on_healthy();
            *process = Some(child);
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                error_kind = "plugin_supervisor",
                plugin = host.id(),
                "plugin worker did not become healthy within startup window"
            );
            let _ = child.stop(std::time::Duration::from_secs(5)).await;
            state.on_failure(std::time::Instant::now());
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// One supervision step for a single plugin: if the process died, mark failure; if healthy, mark
/// running; otherwise consult the backoff policy and respawn when the window has elapsed.
async fn supervise_once(
    host: &dyn plugin::host::PluginHost,
    state: &mut plugin::host::SupervisionState,
    process: &mut Option<plugin::host::PluginProcess>,
) {
    use plugin::host::{PluginHealth, PluginLifecycle, SuperviseAction};

    // Reap-check: a process that exited is a failure regardless of prior lifecycle.
    let process_alive = match process {
        Some(child) => !child.has_exited(),
        None => false,
    };

    if process_alive {
        match host.health_probe().await {
            PluginHealth::Healthy => state.on_healthy(),
            PluginHealth::Unhealthy => {
                // Running-but-unhealthy: stop the stuck worker so the next tick can respawn cleanly.
                if let Some(mut child) = process.take() {
                    let _ = child.stop(std::time::Duration::from_secs(5)).await;
                }
                state.on_failure(std::time::Instant::now());
            }
        }
    } else {
        // No live process. If we thought it was running/starting, record the death now.
        if matches!(
            state.lifecycle(),
            PluginLifecycle::Running | PluginLifecycle::Starting
        ) {
            *process = None;
            state.on_failure(std::time::Instant::now());
        }
    }

    // Act on backoff: respawn when due.
    if state.action_on_tick(std::time::Instant::now()) == SuperviseAction::Spawn {
        try_spawn(host, state, process).await;
    }
}

/// 启动周期性过期清理任务。任务按 `backend.tasks.cleanupIntervalSeconds` 执行，清理远程会话、
/// 录像回放票据、op-token 与 captcha；单次数据库错误只记录告警，不终止 RDaemon。
fn spawn_cleanup_task(state: AppState) {
    let interval_seconds = state.runtime_limits.cleanup_interval_seconds.max(1);
    tokio::spawn(async move {
        let database = state.data_access.database().clone();
        let auth_repository = repository::auth::AuthRepository::new(database.clone());
        let remote_repository = repository::remote::RemoteRepository::new(database);
        let identity_executor = plugin::identity_executor::IdentityExecutorClient::new(
            state.config.identity_executor.socket_path.clone(),
            state.config.identity_executor.hmac_secret.clone(),
        );
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let now = time::now_epoch_millis();
            if let Err(error) = state
                .data_access
                .database()
                .in_context(async |conn| {
                    sqlx::query("SELECT api.reap_tenant_visits()")
                        .execute(conn)
                        .await?;
                    Ok(())
                })
                .await
            {
                tracing::warn!(error_kind = "cleanup", "临时租户授权清理失败：{error}");
            }
            if let Err(error) = auth_repository.delete_expired_op_tokens(now).await {
                tracing::warn!(error_kind = "cleanup", "op-token cleanup failed: {error}");
            }
            if let Err(error) = auth_repository.delete_expired_captchas(now).await {
                tracing::warn!(error_kind = "cleanup", "captcha cleanup failed: {error}");
            }
            if let Err(error) = remote_repository.delete_expired_playback_tokens(now).await {
                tracing::warn!(error_kind = "cleanup", "录像播放票据清理失败: {error}");
            }
            if let Err(error) = remote_repository.delete_expired_sessions(now).await {
                tracing::warn!(
                    error_kind = "cleanup",
                    "remote-session cleanup failed: {error}"
                );
            }
            match identity_executor.cleanup_expired().await {
                Ok(counts) => tracing::debug!(
                    proofs = counts.deleted_proofs,
                    sessions = counts.deleted_sessions,
                    tickets = counts.deleted_tickets,
                    nonces = counts.deleted_nonces,
                    idempotency = counts.deleted_idempotency,
                    attempts = counts.deleted_attempts,
                    "认证库过期记录清理完成"
                ),
                Err(error) => tracing::warn!(error_kind = "cleanup", "认证库过期清理失败：{error}"),
            }
        }
    });
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }

    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .expect("install Ctrl+C handler");
    }

    tracing::info!("shutdown signal received");
}
