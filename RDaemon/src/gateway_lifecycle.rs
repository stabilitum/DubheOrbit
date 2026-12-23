//! Base-Connection Gateway 的进程内生命周期与会话准入状态。
//!
//! 生命周期和活跃会话数被编码在同一个原子字中，因此开始排空与新会话准入之间不存在
//! “已检查准入、尚未增加计数”的竞态。调用方成功取得 [`GatewaySession`] 后只需持有它；
//! 所有正常、错误和取消退出路径都会通过 RAII 自动归还会话计数。

use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use uuid::Uuid;

pub const GATEWAY_LIFECYCLE_PROTOCOL_VERSION: u16 = 1;

const STATE_SHIFT: u32 = 62;
const SESSION_COUNT_MASK: u64 = (1_u64 << STATE_SHIFT) - 1;

/// Gateway 进程生命周期；只能单向从运行推进到排空完成。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GatewayState {
    Running,
    Draining,
    Drained,
}

impl GatewayState {
    const fn code(self) -> u64 {
        match self {
            Self::Running => 0,
            Self::Draining => 1,
            Self::Drained => 2,
        }
    }

    const fn from_word(word: u64) -> Self {
        match word >> STATE_SHIFT {
            0 => Self::Running,
            1 => Self::Draining,
            _ => Self::Drained,
        }
    }
}

/// Gateway control status 将返回的稳定、无敏感信息快照。
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GatewaySnapshot {
    pub instance_id: Uuid,
    pub release_id: String,
    pub protocol_version: u16,
    pub state: GatewayState,
    pub accepting_connections: bool,
    pub active_sessions: u64,
    pub drain_started_at_ms: Option<u64>,
    pub drain_deadline_at_ms: Option<u64>,
    pub drained: bool,
}

/// 新 WebSocket 会话未获准时的稳定错误分类。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    NotAccepting,
    SessionCapacityExceeded,
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::NotAccepting => "Gateway 当前不接受新会话",
            Self::SessionCapacityExceeded => "Gateway 活跃会话计数已达上限",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for AdmissionError {}

/// 集中维护 Gateway 实例身份、不可变 Release 身份、生命周期和活跃会话计数。
pub struct GatewayLifecycle {
    instance_id: Uuid,
    release_id: Arc<str>,
    state_and_sessions: AtomicU64,
    drain_metadata: Mutex<DrainMetadata>,
}

#[derive(Default)]
struct DrainMetadata {
    started_at_ms: Option<u64>,
    deadline_at_ms: Option<u64>,
}

impl GatewayLifecycle {
    /// 创建一个处于 `RUNNING` 的新进程实例。
    ///
    /// `release_id` 必须是不可变 Release 的 `<40位commit SHA>-<pipeline id>` 名称；非法值
    /// 会让 Gateway 启动失败，避免状态响应把可变路径或模糊版本报告为 Release 身份。
    pub fn new(release_id: impl Into<Arc<str>>) -> anyhow::Result<Self> {
        let release_id = release_id.into();
        if !release_id_is_valid(&release_id) {
            anyhow::bail!("Gateway release id 格式非法");
        }
        Ok(Self {
            instance_id: Uuid::new_v4(),
            release_id,
            state_and_sessions: AtomicU64::new(pack(GatewayState::Running, 0)),
            drain_metadata: Mutex::new(DrainMetadata::default()),
        })
    }

    /// 原子完成“确认仍可准入”与“增加活跃会话计数”。
    ///
    /// 返回的 lease 必须覆盖整个 WebSocket 生命周期；释放最后一个排空中会话时，状态自动
    /// 从 `DRAINING` 推进到 `DRAINED`。
    pub fn try_acquire_session(self: &Arc<Self>) -> Result<GatewaySession, AdmissionError> {
        let mut current = self.state_and_sessions.load(Ordering::Acquire);
        loop {
            if GatewayState::from_word(current) != GatewayState::Running {
                return Err(AdmissionError::NotAccepting);
            }
            let active_sessions = session_count(current);
            if active_sessions == SESSION_COUNT_MASK {
                return Err(AdmissionError::SessionCapacityExceeded);
            }
            let next = pack(GatewayState::Running, active_sessions + 1);
            match self.state_and_sessions.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(GatewaySession {
                        lifecycle: Arc::clone(self),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// 幂等地关闭新会话准入；无活跃会话时直接进入 `DRAINED`。
    ///
    /// Gateway 的 root-only lifecycle control socket 通过这个接口触发排空。
    pub fn begin_drain(&self) -> GatewaySnapshot {
        self.begin_drain_internal(None)
    }

    /// 关闭新会话准入并记录有界排空期限；重复调用不会延长既有期限。
    pub fn begin_drain_with_grace(&self, grace_seconds: u64) -> GatewaySnapshot {
        assert!(
            (1..=3600).contains(&grace_seconds),
            "排空宽限期必须在 1..=3600 秒"
        );
        self.begin_drain_internal(Some(grace_seconds))
    }

    fn begin_drain_internal(&self, grace_seconds: Option<u64>) -> GatewaySnapshot {
        let mut metadata = self
            .drain_metadata
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut current = self.state_and_sessions.load(Ordering::Acquire);
        loop {
            if GatewayState::from_word(current) != GatewayState::Running {
                return self.snapshot_from_word_locked(current, &metadata);
            }
            let active_sessions = session_count(current);
            let next_state = if active_sessions == 0 {
                GatewayState::Drained
            } else {
                GatewayState::Draining
            };
            let next = pack(next_state, active_sessions);
            match self.state_and_sessions.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if GatewayState::from_word(next) != GatewayState::Running {
                        let started_at_ms = now_epoch_millis();
                        let deadline_at_ms = grace_seconds.map(|seconds| {
                            started_at_ms.saturating_add(seconds.saturating_mul(1000))
                        });
                        metadata.started_at_ms = Some(started_at_ms);
                        metadata.deadline_at_ms = deadline_at_ms;
                    }
                    return self.snapshot_from_word_locked(next, &metadata);
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// 获取一个来自同次原子读取的生命周期和会话计数快照。
    pub fn snapshot(&self) -> GatewaySnapshot {
        self.snapshot_from_word(self.state_and_sessions.load(Ordering::Acquire))
    }

    fn snapshot_from_word(&self, word: u64) -> GatewaySnapshot {
        let metadata = self
            .drain_metadata
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.snapshot_from_word_locked(word, &metadata)
    }

    fn snapshot_from_word_locked(&self, word: u64, metadata: &DrainMetadata) -> GatewaySnapshot {
        let state = GatewayState::from_word(word);
        GatewaySnapshot {
            instance_id: self.instance_id,
            release_id: self.release_id.to_string(),
            protocol_version: GATEWAY_LIFECYCLE_PROTOCOL_VERSION,
            state,
            accepting_connections: state == GatewayState::Running,
            active_sessions: session_count(word),
            drain_started_at_ms: metadata.started_at_ms,
            drain_deadline_at_ms: metadata.deadline_at_ms,
            drained: state == GatewayState::Drained,
        }
    }

    fn release_session(&self) {
        let mut current = self.state_and_sessions.load(Ordering::Acquire);
        loop {
            let active_sessions = session_count(current);
            debug_assert!(active_sessions > 0, "Gateway 会话计数不得下溢");
            if active_sessions == 0 {
                return;
            }
            let state = GatewayState::from_word(current);
            let remaining = active_sessions - 1;
            let next_state = if state == GatewayState::Draining && remaining == 0 {
                GatewayState::Drained
            } else {
                state
            };
            let next = pack(next_state, remaining);
            match self.state_and_sessions.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }
}

fn now_epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// 一个已获准的活跃 Gateway WebSocket 会话。
#[must_use = "GatewaySession 必须覆盖整个 WebSocket 生命周期"]
pub struct GatewaySession {
    lifecycle: Arc<GatewayLifecycle>,
}

impl Drop for GatewaySession {
    fn drop(&mut self) {
        self.lifecycle.release_session();
    }
}

const fn pack(state: GatewayState, active_sessions: u64) -> u64 {
    (state.code() << STATE_SHIFT) | active_sessions
}

const fn session_count(word: u64) -> u64 {
    word & SESSION_COUNT_MASK
}

fn release_id_is_valid(release_id: &str) -> bool {
    let Some((commit_sha, pipeline_id)) = release_id.split_once('-') else {
        return false;
    };
    commit_sha.len() == 40
        && commit_sha
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && !pipeline_id.is_empty()
        && pipeline_id.bytes().all(|byte| byte.is_ascii_digit())
        && pipeline_id != "0"
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use super::*;

    const RELEASE_ID: &str = "e76c371d1da5642995ef3bb462b6d8556124f4b9-180";

    #[test]
    fn release_id_must_identify_an_immutable_release() {
        assert!(GatewayLifecycle::new(RELEASE_ID).is_ok());
        for invalid in [
            "",
            "main",
            "E76C371D1DA5642995EF3BB462B6D8556124F4B9-180",
            "e76c371d1da5642995ef3bb462b6d8556124f4b9-0",
            "e76c371d1da5642995ef3bb462b6d8556124f4b9-pipeline",
        ] {
            assert!(GatewayLifecycle::new(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn session_lease_counts_all_exit_paths() {
        let lifecycle = Arc::new(GatewayLifecycle::new(RELEASE_ID).expect("lifecycle"));
        let initial = lifecycle.snapshot();
        assert_eq!(initial.release_id, RELEASE_ID);
        assert_eq!(initial.protocol_version, GATEWAY_LIFECYCLE_PROTOCOL_VERSION);
        assert_eq!(initial.state, GatewayState::Running);
        assert!(initial.accepting_connections);
        assert!(!initial.drained);
        assert!(!initial.instance_id.is_nil());
        let serialized = serde_json::to_value(&initial).expect("serialize snapshot");
        assert_eq!(serialized["release_id"], RELEASE_ID);
        assert_eq!(serialized["protocol_version"], 1);
        assert_eq!(serialized["state"], "RUNNING");
        assert_eq!(serialized["accepting_connections"], true);
        assert_eq!(serialized["active_sessions"], 0);
        assert_eq!(serialized["drained"], false);
        let first = lifecycle.try_acquire_session().expect("first session");
        let second = lifecycle.try_acquire_session().expect("second session");
        assert_eq!(lifecycle.snapshot().active_sessions, 2);
        drop(first);
        assert_eq!(lifecycle.snapshot().active_sessions, 1);
        drop(second);
        assert_eq!(lifecycle.snapshot().active_sessions, 0);
        assert_eq!(lifecycle.snapshot().state, GatewayState::Running);
    }

    #[test]
    fn drain_rejects_new_sessions_and_finishes_after_last_lease() {
        let lifecycle = Arc::new(GatewayLifecycle::new(RELEASE_ID).expect("lifecycle"));
        let session = lifecycle.try_acquire_session().expect("session");
        let draining = lifecycle.begin_drain();
        assert_eq!(draining.state, GatewayState::Draining);
        assert!(!draining.accepting_connections);
        assert_eq!(
            lifecycle.try_acquire_session().err(),
            Some(AdmissionError::NotAccepting)
        );
        drop(session);
        let drained = lifecycle.snapshot();
        assert_eq!(drained.state, GatewayState::Drained);
        assert_eq!(drained.active_sessions, 0);
        assert!(drained.drained);
    }

    #[test]
    fn idle_drain_is_immediate_and_idempotent() {
        let lifecycle = GatewayLifecycle::new(RELEASE_ID).expect("lifecycle");
        let first = lifecycle.begin_drain_with_grace(30);
        let second = lifecycle.begin_drain();
        assert_eq!(first, second);
        assert_eq!(first.state, GatewayState::Drained);
        assert!(first.drain_started_at_ms.is_some());
        assert_eq!(
            first.drain_deadline_at_ms,
            first
                .drain_started_at_ms
                .map(|started_at_ms| started_at_ms + 30_000)
        );
    }

    #[test]
    fn concurrent_leases_cannot_escape_the_drain_count() {
        const SESSION_COUNT: usize = 16;
        let lifecycle = Arc::new(GatewayLifecycle::new(RELEASE_ID).expect("lifecycle"));
        let acquired = Arc::new(Barrier::new(SESSION_COUNT + 1));
        let release = Arc::new(Barrier::new(SESSION_COUNT + 1));
        let handles = (0..SESSION_COUNT)
            .map(|_| {
                let lifecycle = Arc::clone(&lifecycle);
                let acquired = Arc::clone(&acquired);
                let release = Arc::clone(&release);
                std::thread::spawn(move || {
                    let _session = lifecycle.try_acquire_session().expect("session");
                    acquired.wait();
                    release.wait();
                })
            })
            .collect::<Vec<_>>();

        acquired.wait();
        assert_eq!(lifecycle.snapshot().active_sessions, SESSION_COUNT as u64);
        assert_eq!(lifecycle.begin_drain().state, GatewayState::Draining);
        release.wait();
        for handle in handles {
            handle.join().expect("session thread");
        }
        assert_eq!(lifecycle.snapshot().state, GatewayState::Drained);
    }
}
