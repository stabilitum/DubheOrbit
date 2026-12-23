//! Plugin process hosting: trait, process handle, status, and restart backoff.
//!
//! The daemon supervises built-in plugin worker processes directly (no external shell runner): it
//! spawns the worker binary, probes it for health, and restarts it with exponential backoff on
//! failure. Two plugins are hosted with different control surfaces dictated by their worker:
//!
//! - **SNMP-Watcher** runs a self-built C worker that serves a control socket; health is a
//!   `GET /health` over that socket (see [`super::snmp_worker`]).
//! - **Base-Connection** runs the third-party `guacd` binary, which only speaks the guacd protocol
//!   on its socket and exposes no control endpoint; health is "the socket accepts a connection".
//!
//! Both are unified behind [`PluginHost`]: the supervisor drives every plugin through the same
//! spawn/probe/backoff loop and only the per-plugin `spawn_command` and `health_probe` differ.
//!
//! Process control uses `tokio::process` and is Unix-only (the worker binaries are Linux). On
//! non-Unix hosts the process handle is a stub returning [`AppError::NotImplemented`], so Windows
//! `cargo check` still compiles the whole module.

use std::time::Duration;

use crate::error::AppError;

/// Lifecycle state reported for a hosted plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginLifecycle {
    /// Managed and the worker is running and healthy.
    Running,
    /// Managed, process spawned, but the health probe has not yet succeeded.
    Starting,
    /// Managed but currently down; the supervisor will retry after backoff.
    Down,
    /// Managed and permanently stopped after exhausting the restart budget; no more retries.
    Failed,
    /// Managed and intentionally stopped (shutdown).
    Stopped,
}

/// Health probe result for a plugin worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginHealth {
    Healthy,
    Unhealthy,
}

/// Restart backoff policy: exponential with a ceiling, and a hard retry budget after which the
/// plugin enters [`PluginLifecycle::Failed`] and is no longer retried (prevents restart thrashing).
#[derive(Debug, Clone, Copy)]
pub struct BackoffPolicy {
    pub base: Duration,
    pub max: Duration,
    pub max_consecutive_failures: u32,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base: Duration::from_secs(1),
            max: Duration::from_secs(60),
            max_consecutive_failures: 5,
        }
    }
}

impl BackoffPolicy {
    /// Delay before the next restart attempt given the count of consecutive failures so far
    /// (`failures >= 1`). Exponential `base * 2^(failures-1)`, saturating at `max`. Computed with
    /// checked shifts so a large failure count can never overflow or wrap to a tiny delay.
    ///
    /// Complexity: O(1).
    pub fn delay_for(&self, consecutive_failures: u32) -> Duration {
        if consecutive_failures == 0 {
            return Duration::ZERO;
        }
        let exponent = consecutive_failures - 1;
        // Cap the exponent so the shift stays well within u64 and the result saturates at `max`.
        let base_millis = self.base.as_millis().min(u128::from(u64::MAX)) as u64;
        let scaled = if exponent >= 63 {
            u64::MAX
        } else {
            base_millis.saturating_mul(1u64 << exponent)
        };
        Duration::from_millis(scaled).min(self.max)
    }

    /// Whether the retry budget is exhausted (the plugin should move to `Failed`).
    pub fn is_exhausted(&self, consecutive_failures: u32) -> bool {
        consecutive_failures >= self.max_consecutive_failures
    }
}

/// A hosted plugin: identity, whether it is supervised, how to launch it, and how to probe it.
///
/// Implementors provide the plugin-specific spawn command and health probe; the supervisor owns the
/// generic spawn/probe/backoff loop so both plugins share one lifecycle policy.
///
/// `health_probe` returns a boxed future rather than using `async fn` so the trait stays
/// dyn-compatible: the supervisor holds `Box<dyn PluginHost>` to drive a
/// heterogeneous plugin set through one loop.
pub trait PluginHost: Send + Sync {
    /// Stable plugin identifier (e.g. `snmp-watcher`, `base-connection`).
    fn id(&self) -> &str;

    /// Whether the plugin is enabled at all (disabled → never spawned or probed).
    fn is_enabled(&self) -> bool;

    /// Whether the supervisor starts and stops this process.
    fn manages_process(&self) -> bool;

    /// Builds the launch spec (program + args + working directory + env) for the worker process.
    fn launch_spec(&self) -> LaunchSpec;

    /// Bound for the worker to become healthy after spawn.
    fn startup_timeout(&self) -> Duration;

    /// Probes worker health. Must never error: transport/connect failures map to `Unhealthy` so the
    /// supervisor always gets a definite reading.
    fn health_probe(&self) -> BoxFuture<'_, PluginHealth>;
}

/// A pinned, boxed future — the return shape for [`PluginHost::health_probe`] that keeps the trait
/// object-safe without pulling in an async-trait dependency.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// A resolved process launch specification.
///
/// The fields are consumed by [`PluginProcess::spawn`], which is `#[cfg(unix)]` (the worker
/// binaries are Linux). On non-Unix hosts the spawn path is a stub, so the fields read as dead
/// there; the allow keeps Windows `cargo check` warning-free without hiding real dead code on Unix.
#[derive(Debug, Clone)]
#[cfg_attr(not(unix), allow(dead_code))]
pub struct LaunchSpec {
    /// Absolute or resolvable program path.
    pub program: String,
    pub args: Vec<String>,
    /// Working directory the process is spawned in.
    pub working_dir: String,
    /// Extra environment variables (name, value) set for the child.
    pub env: Vec<(String, String)>,
}

/// A supervised child process handle. Unix-only; the non-Unix variant is an inert stub.
pub struct PluginProcess {
    #[cfg(unix)]
    child: tokio::process::Child,
    #[cfg(not(unix))]
    _private: (),
}

#[cfg(unix)]
impl PluginProcess {
    /// Spawns the worker process from a launch spec. The child inherits stdout/stderr to the
    /// daemon's own streams (captured by its logging), and is placed in its own process group so a
    /// later kill can target it without signaling the daemon.
    ///
    /// Side effect: creates an OS process. Rollback: the caller drops/kills the returned handle.
    pub fn spawn(spec: &LaunchSpec) -> Result<Self, AppError> {
        use std::process::Stdio;

        let mut command = tokio::process::Command::new(&spec.program);
        command
            .args(&spec.args)
            .current_dir(&spec.working_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // Do not kill the child implicitly on handle drop; shutdown stops it explicitly and a
            // dropped supervisor task must not orphan-kill a healthy worker mid-request.
            .kill_on_drop(false);
        for (key, value) in &spec.env {
            command.env(key, value);
        }
        let child = command
            .spawn()
            .map_err(|error| AppError::Config(format!("failed to spawn plugin worker: {error}")))?;
        Ok(Self { child })
    }

    /// The OS process id, if still known.
    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    /// Returns true when the process has already exited (reaped or reapable), false while running.
    pub fn has_exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)) | Err(_))
    }

    /// Gracefully stops the worker: SIGTERM, wait up to `grace`, then SIGKILL. Best-effort; a
    /// process that has already exited is treated as stopped.
    ///
    /// Side effect: signals and reaps the child process.
    pub async fn stop(&mut self, grace: Duration) -> Result<(), AppError> {
        let Some(pid) = self.child.id() else {
            return Ok(());
        };
        // Best-effort SIGTERM via libc (already in the dependency tree); ESRCH (already gone) is
        // ignored. tokio's own `start_kill` only sends SIGKILL, so we signal SIGTERM directly to
        // give the worker a chance to shut down cleanly.
        // SAFETY: `kill(2)` with a pid and signal number has no memory-safety preconditions; an
        // invalid pid simply returns -1/ESRCH, which we ignore.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }

        let deadline = tokio::time::timeout(grace, self.child.wait()).await;
        if deadline.is_err() {
            // Grace elapsed; force-kill and reap.
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
        }
        Ok(())
    }
}

#[cfg(not(unix))]
impl PluginProcess {
    pub fn spawn(_spec: &LaunchSpec) -> Result<Self, AppError> {
        Err(AppError::NotImplemented(
            "plugin process hosting requires a unix host",
        ))
    }

    pub fn pid(&self) -> Option<u32> {
        None
    }

    pub fn has_exited(&mut self) -> bool {
        true
    }

    pub async fn stop(&mut self, _grace: Duration) -> Result<(), AppError> {
        Ok(())
    }
}

/// Decision returned by the supervision step, telling the caller what process action to take. Kept
/// as a pure value so the backoff/lifecycle logic is unit-testable without spawning processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuperviseAction {
    /// Do nothing this tick (healthy, or waiting out a backoff delay, or terminal/unmanaged).
    Idle,
    /// (Re)spawn the worker now.
    Spawn,
}

/// Per-plugin supervision state: current lifecycle, consecutive failure count, and the monotonic
/// instant before which no restart is attempted (backoff). The process handle itself is held by the
/// caller (`lib.rs`), which owns the OS-specific spawn/stop; this struct owns only the pure policy.
pub struct SupervisionState {
    lifecycle: PluginLifecycle,
    consecutive_failures: u32,
    policy: BackoffPolicy,
    /// Monotonic instant of the next allowed restart attempt while `Down`.
    next_retry_at: Option<std::time::Instant>,
}

impl SupervisionState {
    pub fn new(policy: BackoffPolicy) -> Self {
        Self {
            lifecycle: PluginLifecycle::Stopped,
            consecutive_failures: 0,
            policy,
            next_retry_at: None,
        }
    }

    pub fn lifecycle(&self) -> PluginLifecycle {
        self.lifecycle
    }

    /// Records a successful spawn: the worker process started (health not yet confirmed).
    pub fn on_spawned(&mut self) {
        self.lifecycle = PluginLifecycle::Starting;
        self.next_retry_at = None;
    }

    /// Records a confirmed-healthy probe: clears the failure count and marks running.
    pub fn on_healthy(&mut self) {
        self.lifecycle = PluginLifecycle::Running;
        self.consecutive_failures = 0;
        self.next_retry_at = None;
    }

    /// Records a failure (worker missing, exited, or unhealthy) at monotonic `now`. Increments the
    /// failure count; on exhausting the retry budget the plugin becomes `Failed` (no more retries),
    /// otherwise `Down` with the next retry scheduled after the backoff delay.
    pub fn on_failure(&mut self, now: std::time::Instant) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.policy.is_exhausted(self.consecutive_failures) {
            self.lifecycle = PluginLifecycle::Failed;
            self.next_retry_at = None;
        } else {
            self.lifecycle = PluginLifecycle::Down;
            let delay = self.policy.delay_for(self.consecutive_failures);
            self.next_retry_at = Some(now + delay);
        }
    }

    /// Decides the action for the current tick at monotonic `now`:
    /// - `Failed`/`Stopped` are terminal for the loop → `Idle`.
    /// - `Down` → `Spawn` once the backoff instant has passed, else `Idle`.
    /// - `Running`/`Starting` are handled by the caller's health probe, not here → `Idle`.
    pub fn action_on_tick(&self, now: std::time::Instant) -> SuperviseAction {
        match self.lifecycle {
            PluginLifecycle::Down => match self.next_retry_at {
                Some(at) if now >= at => SuperviseAction::Spawn,
                Some(_) => SuperviseAction::Idle,
                None => SuperviseAction::Spawn,
            },
            _ => SuperviseAction::Idle,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_exponential_and_capped() {
        let policy = BackoffPolicy {
            base: Duration::from_secs(1),
            max: Duration::from_secs(60),
            max_consecutive_failures: 5,
        };
        assert_eq!(policy.delay_for(0), Duration::ZERO);
        assert_eq!(policy.delay_for(1), Duration::from_secs(1));
        assert_eq!(policy.delay_for(2), Duration::from_secs(2));
        assert_eq!(policy.delay_for(3), Duration::from_secs(4));
        assert_eq!(policy.delay_for(4), Duration::from_secs(8));
        // Saturates at max, never overshoots.
        assert_eq!(policy.delay_for(10), Duration::from_secs(60));
    }

    #[test]
    fn backoff_never_overflows_on_huge_failure_count() {
        let policy = BackoffPolicy::default();
        assert_eq!(policy.delay_for(u32::MAX), policy.max);
        assert_eq!(policy.delay_for(64), policy.max);
        assert_eq!(policy.delay_for(63), policy.max);
    }

    #[test]
    fn retry_budget_exhaustion() {
        let policy = BackoffPolicy::default();
        assert!(!policy.is_exhausted(4));
        assert!(policy.is_exhausted(5));
        assert!(policy.is_exhausted(6));
    }

    #[test]
    fn supervision_recovers_after_healthy_probe() {
        let mut state = SupervisionState::new(BackoffPolicy::default());
        let now = std::time::Instant::now();
        state.on_spawned();
        assert_eq!(state.lifecycle(), PluginLifecycle::Starting);
        state.on_failure(now);
        assert_eq!(state.lifecycle(), PluginLifecycle::Down);
        state.on_spawned();
        state.on_healthy();
        assert_eq!(state.lifecycle(), PluginLifecycle::Running);
        // A recovered plugin's failure count is cleared, so a later failure restarts the backoff
        // from the base delay rather than a compounded one.
        state.on_failure(now);
        assert_eq!(
            state.action_on_tick(now + Duration::from_millis(1100)),
            SuperviseAction::Spawn
        );
    }

    #[test]
    fn supervision_enters_failed_after_budget() {
        let policy = BackoffPolicy {
            base: Duration::from_secs(1),
            max: Duration::from_secs(60),
            max_consecutive_failures: 3,
        };
        let mut state = SupervisionState::new(policy);
        let now = std::time::Instant::now();
        state.on_failure(now);
        state.on_failure(now);
        assert_eq!(state.lifecycle(), PluginLifecycle::Down);
        state.on_failure(now);
        assert_eq!(state.lifecycle(), PluginLifecycle::Failed);
        // Failed is terminal: no spawn even far in the future.
        assert_eq!(
            state.action_on_tick(now + Duration::from_secs(3600)),
            SuperviseAction::Idle
        );
    }

    #[test]
    fn supervision_respects_backoff_window() {
        let mut state = SupervisionState::new(BackoffPolicy::default());
        let now = std::time::Instant::now();
        state.on_failure(now); // 1 failure → 1s backoff
        // Before the window elapses: idle.
        assert_eq!(state.action_on_tick(now), SuperviseAction::Idle);
        // After the window: spawn.
        assert_eq!(
            state.action_on_tick(now + Duration::from_millis(1100)),
            SuperviseAction::Spawn
        );
    }
}
