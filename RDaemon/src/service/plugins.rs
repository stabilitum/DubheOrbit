//! Plugin hosting service: concrete [`PluginHost`] implementations.
//!
//! Two built-in plugins are hosted, each wrapping its config into the shared [`PluginHost`]
//! contract so the supervisor drives them identically:
//!
//! - [`SnmpWatcherHost`] spawns the self-built C worker and probes it over its control socket.
//! - [`BaseConnectionHost`] spawns the third-party `guacd` binary and probes its socket for
//!   acceptance (guacd has no control endpoint).
//!
use std::path::Path;
use std::time::Duration;

use crate::config::AppConfig;
use crate::plugin::guacd;
use crate::plugin::host::{LaunchSpec, PluginHealth, PluginHost};
use crate::plugin::snmp_worker::SnmpWorkerClient;

/// Resolves `program` against a plugin base directory: absolute paths and PATH-only names (no
/// separator) are returned unchanged; relative paths with a separator are joined to `base` with a
/// forward slash. The daemon and its worker binaries run on Linux, so paths are built Unix-style
/// rather than with the host OS separator (keeps behavior identical when the daemon is
/// cross-compiled or tested on Windows).
fn resolve_program(base: &str, program: &str) -> String {
    if program.starts_with('/') {
        return program.to_string();
    }
    // A bare command name (no separator) is resolved via PATH by the OS; keep it as-is.
    if !program.contains('/') {
        return program.to_string();
    }
    format!("{}/{}", base.trim_end_matches('/'), program)
}

// ---- SNMP-Watcher host -------------------------------------------------------------------------

/// Hosts the SNMP-Watcher C worker. Health is a `GET /health` over the worker's control socket.
pub struct SnmpWatcherHost {
    enabled: bool,
    manage_process: bool,
    path: String,
    worker: String,
    socket_path: String,
    executor_socket_path: String,
    startup_timeout: Duration,
    client: SnmpWorkerClient,
}

impl SnmpWatcherHost {
    pub fn from_config(config: &AppConfig) -> Self {
        let plugin = &config.plugins.snmp_watcher;
        Self {
            enabled: plugin.enabled,
            manage_process: plugin.manage_process,
            path: plugin.path.clone(),
            worker: plugin.worker.clone(),
            socket_path: plugin.api.socket_path.clone(),
            executor_socket_path: plugin.api.executor_socket_path.clone(),
            startup_timeout: Duration::from_millis(plugin.startup_timeout_ms),
            client: SnmpWorkerClient::new(plugin.api.socket_path.clone()),
        }
    }
}

impl PluginHost for SnmpWatcherHost {
    fn id(&self) -> &str {
        "snmp-watcher"
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn manages_process(&self) -> bool {
        self.manage_process
    }

    fn launch_spec(&self) -> LaunchSpec {
        // worker 只从执行面 Unix socket 获取内存快照；RDaemon 不注入任何配置文件路径。
        LaunchSpec {
            program: resolve_program(&self.path, &self.worker),
            args: Vec::new(),
            working_dir: self.path.clone(),
            env: vec![
                (
                    "SNMP_WATCHER_EXECUTOR_SOCKET".to_string(),
                    self.executor_socket_path.clone(),
                ),
                (
                    "SNMP_WATCHER_RUNTIME_DIR".to_string(),
                    format!("{}/runtime", self.path),
                ),
                (
                    "SNMP_WATCHER_API_SOCKET".to_string(),
                    self.socket_path.clone(),
                ),
            ],
        }
    }

    fn startup_timeout(&self) -> Duration {
        self.startup_timeout
    }

    fn health_probe(&self) -> crate::plugin::host::BoxFuture<'_, PluginHealth> {
        Box::pin(async move {
            if self.client.health().await {
                PluginHealth::Healthy
            } else {
                PluginHealth::Unhealthy
            }
        })
    }
}

// ---- Base-Connection host ----------------------------------------------------------------------

/// Hosts the third-party `guacd` binary. Health is "the control socket accepts a connection", since
/// guacd exposes no control endpoint.
pub struct BaseConnectionHost {
    enabled: bool,
    manage_process: bool,
    path: String,
    executable: String,
    socket_path: String,
    log_level: String,
    startup_timeout: Duration,
    probe_timeout: Duration,
}

impl BaseConnectionHost {
    pub fn from_config(config: &AppConfig) -> Self {
        let plugin = &config.plugins.base_connection;
        Self {
            enabled: plugin.enabled,
            manage_process: plugin.manage_process,
            path: plugin.path.clone(),
            executable: plugin.executable.clone(),
            socket_path: plugin.socket_path.clone(),
            log_level: plugin.log_level.clone(),
            startup_timeout: Duration::from_millis(plugin.startup_timeout_ms),
            // A socket-accept probe is near-instant; bound it well under the health interval.
            probe_timeout: Duration::from_secs(2),
        }
    }
}

impl PluginHost for BaseConnectionHost {
    fn id(&self) -> &str {
        "base-connection"
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn manages_process(&self) -> bool {
        self.manage_process
    }

    fn launch_spec(&self) -> LaunchSpec {
        // guacd -U <socket> -f (foreground) -L <log-level>. The socket root env mirrors the runner
        // so guacd creates per-connection sockets under the managed directory.
        let socket_root = Path::new(&self.socket_path)
            .parent()
            .map(|parent| parent.to_string_lossy().into_owned())
            .unwrap_or_default();
        LaunchSpec {
            program: resolve_program(&self.path, &self.executable),
            args: vec![
                "-U".to_string(),
                self.socket_path.clone(),
                "-f".to_string(),
                "-L".to_string(),
                self.log_level.clone(),
            ],
            working_dir: self.path.clone(),
            env: vec![("GUACD_DAEMON_SOCKET_ROOT".to_string(), socket_root)],
        }
    }

    fn startup_timeout(&self) -> Duration {
        self.startup_timeout
    }

    fn health_probe(&self) -> crate::plugin::host::BoxFuture<'_, PluginHealth> {
        Box::pin(async move {
            if guacd::probe_socket(&self.socket_path, self.probe_timeout).await {
                PluginHealth::Healthy
            } else {
                PluginHealth::Unhealthy
            }
        })
    }
}

pub fn build_hosts(config: &AppConfig) -> Vec<Box<dyn PluginHost>> {
    vec![
        Box::new(SnmpWatcherHost::from_config(config)),
        Box::new(BaseConnectionHost::from_config(config)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_program_keeps_bare_command() {
        assert_eq!(
            resolve_program("./Plugins/baseConnection", "guacd"),
            "guacd"
        );
    }

    #[test]
    fn resolve_program_joins_relative_with_separator() {
        assert_eq!(
            resolve_program("./Plugins/snmpWatcher", "bin/snmp-watcher-worker"),
            "./Plugins/snmpWatcher/bin/snmp-watcher-worker"
        );
    }

    #[test]
    fn resolve_program_keeps_absolute() {
        assert_eq!(
            resolve_program("./base", "/usr/sbin/guacd"),
            "/usr/sbin/guacd"
        );
    }

    #[test]
    fn snmp_launch_spec_sets_worker_env() {
        let config: AppConfig = serde_yaml::from_str("{}").expect("default config");
        let host = SnmpWatcherHost::from_config(&config);
        let spec = host.launch_spec();
        assert!(spec.program.ends_with("snmp-watcher-worker"));
        assert!(spec.env.iter().any(|(k, _)| k == "SNMP_WATCHER_API_SOCKET"));
        assert!(
            spec.env
                .iter()
                .any(|(k, _)| k == "SNMP_WATCHER_EXECUTOR_SOCKET")
        );
    }

    #[test]
    fn base_connection_launch_spec_builds_guacd_args() {
        let config: AppConfig = serde_yaml::from_str("{}").expect("default config");
        let host = BaseConnectionHost::from_config(&config);
        let spec = host.launch_spec();
        assert_eq!(spec.args[0], "-U");
        assert!(spec.args.contains(&"-f".to_string()));
        assert!(
            spec.env
                .iter()
                .any(|(k, _)| k == "GUACD_DAEMON_SOCKET_ROOT")
        );
    }
}
