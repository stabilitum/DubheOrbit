//! recordingsManager 基础框架：受限依赖探针与有界专用工作池。
//! 平级插件独占该工作池；不再由 storageExecutor 实例化，媒体业务入口见设计方案。

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub max_threads: usize,
    pub max_queued_jobs: usize,
    pub ffmpeg_path: PathBuf,
    pub ffprobe_path: PathBuf,
    pub renderer_path: PathBuf,
    pub control_socket_path: PathBuf,
    pub storage_socket_path: PathBuf,
    #[serde(default)]
    pub hardware_device: Option<String>,
    #[serde(default)]
    pub device_allowlist: Vec<String>,
    #[serde(default)]
    pub policy: adms_rdaemon::recordings_engine::policy::Policy,
}

impl Config {
    pub fn validate(&self) -> anyhow::Result<()> {
        self.policy.validate()?;
        adms_rdaemon::recordings_engine::media::validate_devices(
            self.hardware_device.as_deref(),
            &self.device_allowlist,
        )?;
        if !(1..=8).contains(&self.max_threads) || !(1..=1024).contains(&self.max_queued_jobs) {
            bail!("recordingsManager 线程或队列上限无效");
        }
        if self.policy.enabled
            && self.max_threads
                <= adms_rdaemon::recordings_engine::media::Encoder::Openh264.thread_cost()
        {
            bail!("启用录像至少需要 8 个计算线程预算（共享解析线程及媒体进程）");
        }
        for path in [
            &self.ffmpeg_path,
            &self.ffprobe_path,
            &self.renderer_path,
            &self.control_socket_path,
            &self.storage_socket_path,
        ] {
            if path.as_os_str().is_empty()
                || path
                    .components()
                    .any(|part| matches!(part, std::path::Component::ParentDir))
            {
                bail!("recordingsManager 工具路径无效");
            }
        }
        Ok(())
    }

    /// 运维探针只做顺序依赖检查，不再启动第二组工作线程，也不访问数据库或密钥。
    pub fn check_dependencies(&self) -> anyhow::Result<Status> {
        self.validate()?;
        if !tool_ready(&self.ffmpeg_path) || !tool_ready(&self.ffprobe_path) {
            bail!("recordingsManager 依赖未就绪");
        }
        Ok(Status {
            phase: "framework",
            max_threads: self.max_threads,
            max_queued_jobs: self.max_queued_jobs,
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    phase: &'static str,
    max_threads: usize,
    max_queued_jobs: usize,
}

#[derive(Debug)]
struct DependencyProbe {
    reply: oneshot::Sender<bool>,
}

/// 所有任务通过固定大小队列进入专用线程；队列满立即拒绝，不阻塞 IPC runtime。
/// 本轮只开放依赖健康探针，不接受路径、命令参数、DEK 或媒体 payload。
pub struct RecordingsManager {
    config: Arc<Config>,
    sender: Option<mpsc::SyncSender<DependencyProbe>>,
    workers: Vec<JoinHandle<()>>,
}

impl RecordingsManager {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        config.validate()?;
        let config = Arc::new(config);
        let (sender, receiver) = mpsc::sync_channel::<DependencyProbe>(config.max_queued_jobs);
        let receiver = Arc::new(Mutex::new(receiver));
        let mut manager = Self {
            config: Arc::clone(&config),
            sender: Some(sender),
            workers: Vec::new(),
        };
        for index in 0..config.max_threads {
            let receiver = Arc::clone(&receiver);
            let config = Arc::clone(&config);
            let worker = std::thread::Builder::new()
                .name(format!("recordings-{index}"))
                .spawn(move || {
                    loop {
                        let job = match receiver.lock() {
                            Ok(receiver) => receiver.recv(),
                            Err(_) => return,
                        };
                        let Ok(job) = job else { return };
                        if job.reply.is_closed() {
                            continue;
                        }
                        let ready =
                            tool_ready(&config.ffmpeg_path) && tool_ready(&config.ffprobe_path);
                        let _ = job.reply.send(ready);
                    }
                })
                .context("recordingsManager 无法启动工作线程")?;
            manager.workers.push(worker);
        }
        Ok(manager)
    }

    /// 经实际工作池执行无媒体输入的版本探针；失败、背压或超时均返回 unavailable。
    pub async fn health(&self) -> bool {
        let (reply, result) = oneshot::channel();
        let Some(sender) = &self.sender else {
            return false;
        };
        if sender.try_send(DependencyProbe { reply }).is_err() {
            return false;
        }
        matches!(
            tokio::time::timeout(Duration::from_secs(5), result).await,
            Ok(Ok(true))
        )
    }

    pub fn status(&self) -> Status {
        Status {
            phase: "framework",
            max_threads: self.config.max_threads,
            max_queued_jobs: self.config.max_queued_jobs,
        }
    }
}

impl std::fmt::Debug for RecordingsManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecordingsManager")
            .field("max_threads", &self.config.max_threads)
            .finish()
    }
}

impl Drop for RecordingsManager {
    fn drop(&mut self) {
        self.sender.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn tool_ready(path: &std::path::Path) -> bool {
    let Ok(mut child) = Command::new(path)
        .arg("-version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            max_threads: 8,
            max_queued_jobs: 16,
            ffmpeg_path: "/missing/ffmpeg".into(),
            ffprobe_path: "/missing/ffprobe".into(),
            renderer_path: "/missing/renderer".into(),
            control_socket_path: "/missing/control.sock".into(),
            storage_socket_path: "/missing/storage.sock".into(),
            hardware_device: None,
            device_allowlist: Vec::new(),
            policy: Default::default(),
        }
    }

    #[test]
    fn rejects_unbounded_resources_and_path_traversal() {
        for value in [0, 9, 65, usize::MAX] {
            let mut config = config();
            config.max_threads = value;
            assert!(config.validate().is_err());
        }
        for value in [0, 1025] {
            let mut config = config();
            config.max_queued_jobs = value;
            assert!(config.validate().is_err());
        }
        let mut config = config();
        config.ffmpeg_path = "../ffmpeg".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn enabled_media_reserves_all_measured_threads() {
        let mut config = config();
        config.policy.enabled = true;
        for threads in 1..8 {
            config.max_threads = threads;
            assert!(config.validate().is_err());
        }
        config.max_threads = 8;
        assert!(config.validate().is_ok());
    }

    #[tokio::test]
    async fn missing_dependencies_fail_health_without_blocking_runtime() {
        let manager = RecordingsManager::new(config()).unwrap();
        let (first, second) = tokio::join!(manager.health(), manager.health());
        assert!(!first && !second);
        assert_eq!(manager.workers.len(), 8);
    }

    #[tokio::test]
    async fn saturated_queue_rejects_without_waiting() {
        let (sender, _receiver) = mpsc::sync_channel(1);
        let (reply, _result) = oneshot::channel();
        sender.try_send(DependencyProbe { reply }).unwrap();
        let manager = RecordingsManager {
            config: Arc::new(config()),
            sender: Some(sender),
            workers: Vec::new(),
        };
        assert!(!manager.health().await);
    }

    #[cfg(unix)]
    #[test]
    fn dependency_probe_kills_hung_process() {
        let directory =
            std::env::temp_dir().join(format!("recordings-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let tool = directory.join("tool");
        std::fs::write(&tool, "#!/bin/sh\nexec sleep 30\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!tool_ready(&tool));
        std::fs::remove_dir_all(directory).unwrap();
    }
}
