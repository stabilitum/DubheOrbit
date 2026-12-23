//! Gateway 录像异步入口：实时路径只排队 Bytes，独立任务组帧、等待持久 ACK。

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, ensure};
use axum::body::Bytes;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::recording_contract::{
    Direction, RecordingContext, TapEvent, TapKind, TapStart, append_raw,
};
use crate::recording_transport as wire;
use crate::recordings_engine::resources::{Budget, Reservation};

static GLOBAL: OnceLock<(usize, Arc<Budget>)> = OnceLock::new();
const TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_BYTES: usize = 64 * 1024;

/// 控制面下发的非敏感入口预算；与可降级派生缓存预算独立。
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestLimits {
    pub session_bytes: usize,
    pub global_bytes: usize,
    pub queue_packets: usize,
    pub backpressure_ms: u64,
}

impl IngestLimits {
    pub fn from_policy(policy: &crate::recordings_engine::policy::Policy) -> Self {
        Self {
            session_bytes: policy.ingest_session_bytes,
            global_bytes: policy.ingest_global_bytes,
            queue_packets: policy.ingest_queue_packets,
            backpressure_ms: policy.ingest_backpressure_ms,
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (2 * 1024 * 1024..=5 * 1024 * 1024).contains(&self.session_bytes)
                && (self.session_bytes..=64 * 1024 * 1024).contains(&self.global_bytes)
                && (64..=1024).contains(&self.queue_packets)
                && (100..=5000).contains(&self.backpressure_ms),
            "录像入口预算无效"
        );
        Ok(())
    }
}

/// 以固定客户端组发布录像入口；父目录的组不会自动成为新 socket 的组。
/// 拒绝不安全目录，绑定或权限设置失败时返回错误，不启动接收循环。
pub fn bind_ingest_listener(path: &std::path::Path) -> anyhow::Result<tokio::net::UnixListener> {
    bind_ingest_socket(
        path,
        unsafe { libc::geteuid() },
        crate::plugin::gateway_control::resolve_group_gid("adms-recordings-client")?,
    )
}

fn bind_ingest_socket(
    path: &std::path::Path,
    uid: u32,
    gid: u32,
) -> anyhow::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, chown};

    let parent = path.parent().context("录像入口目录缺失")?;
    let metadata = std::fs::symlink_metadata(parent)?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == uid
            && metadata.gid() == gid
            && metadata.permissions().mode() & 0o7777 == 0o750,
        "录像入口目录权限无效"
    );
    if path.exists() {
        ensure!(
            std::fs::symlink_metadata(path)?.file_type().is_socket(),
            "录像入口路径不是 socket"
        );
        std::fs::remove_file(path)?;
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    chown(path, None, Some(gid))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

/// 由内核 UID 校验固定服务身份，不接受调用方自行声明的角色。
pub fn verify_peer(stream: &tokio::net::UnixStream, account: &str) -> anyhow::Result<()> {
    let uid = crate::plugin::gateway_control::resolve_user_uid(account)?;
    ensure!(stream.peer_cred()?.uid() == uid, "录像 IPC 身份不匹配");
    Ok(())
}

pub struct TapSender {
    sender: tokio::sync::mpsc::Sender<Packet>,
    done: tokio::task::JoinHandle<anyhow::Result<()>>,
    session: Arc<Budget>,
    global: Arc<Budget>,
    backpressure: Duration,
    session_id: Uuid,
}

struct Packet {
    payload: Bytes,
    direction: Direction,
    timestamp: u64,
    _session: Option<Reservation>,
    _global: Option<Reservation>,
}

impl TapSender {
    /// 建立受 peer 身份保护的唯一入口，初始 0/0 ACK 后才允许开始转发。
    pub async fn connect(
        session: Uuid,
        context: RecordingContext,
        capability: String,
        limits: IngestLimits,
    ) -> anyhow::Result<Self> {
        context.validate()?;
        limits.validate()?;
        let mut stream = tokio::time::timeout(
            TIMEOUT,
            tokio::net::UnixStream::connect("/run/devicemanage/recordings-tap/tap.sock"),
        )
        .await??;
        verify_peer(&stream, "adms-recordings")?;
        let epoch = context.epoch;
        let start = TapStart {
            context: context.clone(),
            next_chunk: 0,
            next_frame: 0,
            raw_capability: capability,
        };
        tokio::time::timeout(
            TIMEOUT,
            send_event(
                &mut stream,
                TapEvent {
                    kind: TapKind::SessionStart,
                    session,
                    epoch,
                    sequence: 0,
                    payload: serde_json::to_vec(&start)?,
                },
                (0, 0),
            ),
        )
        .await??;
        let (global_limit, global) = GLOBAL.get_or_init(|| {
            (
                limits.global_bytes,
                Budget::new(limits.global_bytes).expect("已校验录像预算"),
            )
        });
        ensure!(
            *global_limit == limits.global_bytes,
            "全局录像预算变更需要重启 Gateway"
        );
        let global = Arc::clone(global);
        let budget = Budget::new(limits.session_bytes)?;
        let writer_session = budget
            .reserve(wire::MAX_CHUNK_BYTES)
            .context("录像组帧预算不足")?;
        let writer_global = global
            .reserve(wire::MAX_CHUNK_BYTES)
            .context("录像全局组帧预算不足")?;
        let (sender, receiver) = tokio::sync::mpsc::channel(limits.queue_packets);
        let done = tokio::spawn(async move {
            let _reservation = (writer_session, writer_global);
            run_writer(stream, session, context, receiver).await
        });
        Ok(Self {
            sender,
            done,
            session: budget,
            global,
            backpressure: Duration::from_millis(limits.backpressure_ms),
            session_id: session,
        })
    }

    /// 不执行存储 IO；短时背压等待空间，关闭或超时返回 false，取消自动归还预算。
    pub fn send(
        &self,
        direction: Direction,
        payload: Bytes,
    ) -> impl std::future::Future<Output = bool> + Send + '_ {
        let timestamp = now_millis();
        async move {
            if payload.is_empty() || direction == Direction::Context {
                return false;
            }
            let bytes = payload.len();
            // 浏览器帧与 guacd 片段均有 1 MiB 上限，拒绝无法准入的单包而非永远等待。
            if bytes > 1024 * 1024 {
                tracing::warn!(reason_code = "RECORDING_PACKET_TOO_LARGE", session_id = %self.session_id, "录像来源包超限");
                return false;
            }
            let enqueue = async {
                let permit = self.sender.reserve().await.map_err(|_| ())?;
                loop {
                    let session_changed = self.session.released();
                    let global_changed = self.global.released();
                    tokio::pin!(session_changed, global_changed);
                    session_changed.as_mut().enable();
                    global_changed.as_mut().enable();
                    let mut waiting_global = false;
                    if let Some(session) = self.session.reserve(bytes) {
                        if let Some(global) = self.global.reserve(bytes) {
                            permit.send(Packet {
                                payload,
                                direction,
                                timestamp,
                                _session: Some(session),
                                _global: Some(global),
                            });
                            return Ok(());
                        }
                        drop(session);
                        waiting_global = true;
                    }
                    tokio::select! {
                        _ = session_changed, if !waiting_global => {},
                        _ = global_changed, if waiting_global => {},
                        _ = self.sender.closed() => return Err(()),
                    }
                }
            };
            match tokio::time::timeout(self.backpressure, enqueue).await {
                Ok(Ok(())) => true,
                outcome => {
                    let reason_code = if outcome.is_err() {
                        "RECORDING_BACKPRESSURE_TIMEOUT"
                    } else {
                        "RECORDING_WRITER_CLOSED"
                    };
                    tracing::warn!(reason_code, session_id = %self.session_id, payload_bytes = bytes,
                    queued_bytes = self.session.used(), global_bytes = self.global.used(), "录像入口持续拥塞或关闭");
                    false
                }
            }
        }
    }

    pub async fn failed(&self) {
        self.sender.closed().await;
    }

    /// 只在转发停止后等待队列排空和最终封存 ACK；超时不得宣称录像完成。
    pub async fn finish(self, completed: bool) -> bool {
        let Self {
            sender, mut done, ..
        } = self;
        let sent = tokio::time::timeout(
            TIMEOUT,
            sender.send(Packet {
                payload: Bytes::from_static(if completed { &[1] } else { &[0] }),
                direction: Direction::Context,
                timestamp: 0,
                _session: None,
                _global: None,
            }),
        )
        .await;
        drop(sender);
        if !matches!(sent, Ok(Ok(()))) {
            done.abort();
            return false;
        }
        match tokio::time::timeout(Duration::from_secs(15), &mut done).await {
            Ok(Ok(Ok(()))) => true,
            _ => {
                done.abort();
                false
            }
        }
    }
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

async fn send_event(
    stream: &mut tokio::net::UnixStream,
    event: TapEvent,
    expected: (u64, u64),
) -> anyhow::Result<()> {
    // 头和正文分别写入，避免把完整 raw 再拷贝进第二个发送缓冲。
    let header = event.encode_header()?;
    stream
        .write_all(&((header.len() + event.payload.len()) as u32).to_be_bytes())
        .await?;
    stream.write_all(&header).await?;
    stream.write_all(&event.payload).await?;
    ensure!(
        wire::read_ack(stream).await? == expected,
        "录像持久 ACK 不匹配"
    );
    Ok(())
}

struct Writer {
    stream: tokio::net::UnixStream,
    session: Uuid,
    epoch: Uuid,
    chunk: u64,
    frame: u64,
    bytes: Vec<u8>,
}

impl Writer {
    async fn event(
        &mut self,
        kind: TapKind,
        payload: Vec<u8>,
        next_chunk: u64,
    ) -> anyhow::Result<()> {
        tokio::time::timeout(
            TIMEOUT,
            send_event(
                &mut self.stream,
                TapEvent {
                    kind,
                    session: self.session,
                    epoch: self.epoch,
                    sequence: self.frame,
                    payload,
                },
                (next_chunk, self.frame),
            ),
        )
        .await??;
        self.chunk = next_chunk;
        Ok(())
    }

    async fn flush(&mut self) -> anyhow::Result<()> {
        if !self.bytes.is_empty() {
            let bytes = std::mem::take(&mut self.bytes);
            self.event(
                TapKind::FrameBatch,
                bytes,
                self.chunk.checked_add(1).context("录像块耗尽")?,
            )
            .await?;
        }
        Ok(())
    }

    async fn append(
        &mut self,
        direction: Direction,
        timestamp: u64,
        payload: &[u8],
    ) -> anyhow::Result<()> {
        for fragment in payload.chunks(FRAME_BYTES) {
            if self.bytes.len() + crate::recording_contract::RAW_HEADER_BYTES + fragment.len()
                > wire::MAX_CHUNK_BYTES
            {
                self.flush().await?;
            }
            append_raw(&mut self.bytes, self.frame, direction, timestamp, fragment)?;
            self.frame = self.frame.checked_add(1).context("录像帧耗尽")?;
        }
        Ok(())
    }
}

async fn run_writer(
    stream: tokio::net::UnixStream,
    session: Uuid,
    context: RecordingContext,
    mut receiver: tokio::sync::mpsc::Receiver<Packet>,
) -> anyhow::Result<()> {
    let mut writer = Writer {
        stream,
        session,
        epoch: context.epoch,
        chunk: 0,
        frame: 0,
        bytes: Vec::with_capacity(wire::MAX_CHUNK_BYTES),
    };
    let result = async {
        writer.append(Direction::Context, now_millis(), &serde_json::to_vec(&context)?).await?;
        writer.flush().await?;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                packet = receiver.recv() => {
                    let packet = packet.context("录像队列未封存即关闭")?;
                    if packet.direction == Direction::Context {
                        writer.flush().await?;
                        writer.event(TapKind::SessionEnd, packet.payload.to_vec(), writer.chunk).await?;
                        return Ok::<(), anyhow::Error>(());
                    }
                    writer.append(packet.direction, packet.timestamp, &packet.payload).await?;
                }
                _ = tick.tick() => {
                    writer.flush().await?;
                    writer.event(TapKind::DurableWatermark, vec![], writer.chunk).await?;
                }
            }
        }
    }.await;
    if result.is_err() {
        receiver.close();
        tracing::warn!(reason_code="RECORDING_WRITER_FAILED",session_id=%session,"权威录像通道失败，结束远控会话");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn ingest_socket_sets_client_group_without_relying_on_directory_setgid() {
        let directory = std::env::temp_dir().join(format!("recording-socket-{}", Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o750)).unwrap();
        let metadata = std::fs::symlink_metadata(&directory).unwrap();
        let path = directory.join("tap.sock");
        let listener = bind_ingest_socket(&path, metadata.uid(), metadata.gid()).unwrap();
        let socket = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(socket.gid(), metadata.gid());
        assert_eq!(socket.permissions().mode() & 0o777, 0o660);
        let client = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        assert_eq!(server.peer_cred().unwrap().uid(), metadata.uid());
        drop((client, server, listener));
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"existing").unwrap();
        assert!(bind_ingest_socket(&path, metadata.uid(), metadata.gid()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"existing");
        std::fs::remove_file(&path).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(bind_ingest_socket(&path, metadata.uid(), metadata.gid()).is_err());
        std::fs::remove_dir(&directory).unwrap();
    }

    fn context() -> RecordingContext {
        RecordingContext {
            version: 2,
            epoch: Uuid::new_v4(),
            protocol: "rdp".into(),
            width: 1280,
            height: 720,
            dpi: 96,
            argument_names: vec![],
            ready_id: "$ready".into(),
        }
    }

    #[tokio::test]
    async fn large_source_is_split_and_finish_waits_for_final_durable_ack() {
        let (client, mut server) = tokio::net::UnixStream::pair().unwrap();
        let session = Uuid::new_v4();
        let context = context();
        let epoch = context.epoch;
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let done = tokio::spawn(run_writer(client, session, context, receiver));
        let tap = TapSender {
            sender,
            done,
            session: Budget::new(5 * 1024 * 1024).unwrap(),
            global: Budget::new(64 * 1024 * 1024).unwrap(),
            backpressure: TIMEOUT,
            session_id: session,
        };
        let payload =
            crate::gateway_protocol::encode_instruction("blob", &["7", &"A".repeat(60_000)])
                .repeat(15);
        let expected = payload.as_bytes().to_vec();
        assert!(
            tap.send(Direction::ServerToClient, Bytes::from(payload))
                .await
        );
        let done = tokio::spawn(tap.finish(true));
        let mut decoder = crate::recording_contract::RawDecoder::default();
        let mut chunk = 0;
        let mut frame = 0;
        let mut actual = Vec::new();
        loop {
            let length = server.read_u32().await.unwrap() as usize;
            let mut bytes = vec![0; length];
            server.read_exact(&mut bytes).await.unwrap();
            let event = TapEvent::decode(&bytes).unwrap();
            assert_eq!((event.session, event.epoch), (session, epoch));
            match event.kind {
                TapKind::FrameBatch => {
                    assert!(event.payload.len() <= wire::MAX_CHUNK_BYTES);
                    for source in decoder.push(&event.payload).unwrap() {
                        if source.direction != Direction::Context {
                            actual.extend_from_slice(&source.payload);
                        }
                        frame = source.sequence + 1;
                    }
                    decoder.finish().unwrap();
                    chunk += 1;
                }
                TapKind::SessionEnd => {
                    assert_eq!(event.payload, [1]);
                    assert!(!done.is_finished());
                }
                TapKind::DurableWatermark => {}
                _ => panic!("非预期入口事件"),
            }
            assert_eq!(event.sequence, frame);
            wire::write_ack(&mut server, chunk, frame).await.unwrap();
            if event.kind == TapKind::SessionEnd {
                break;
            }
        }
        assert_eq!(actual, expected);
        assert!(chunk > 2);
        assert!(done.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn missing_ack_closes_consumer_and_cannot_report_completion() {
        let (client, _server) = tokio::net::UnixStream::pair().unwrap();
        let (_sender, receiver) = tokio::sync::mpsc::channel(1);
        let result = run_writer(client, Uuid::new_v4(), context(), receiver).await;
        assert!(result.is_err());
    }

    fn queued_tap(
        session_bytes: usize,
        global: Arc<Budget>,
        packets: usize,
    ) -> (TapSender, tokio::sync::mpsc::Receiver<Packet>) {
        let (sender, receiver) = tokio::sync::mpsc::channel(packets);
        (
            TapSender {
                sender,
                done: tokio::spawn(async { Ok(()) }),
                session: Budget::new(session_bytes).unwrap(),
                global,
                backpressure: Duration::from_secs(5),
                session_id: Uuid::new_v4(),
            },
            receiver,
        )
    }

    #[tokio::test]
    async fn full_queue_waits_then_recovers_and_dead_consumer_releases_budget() {
        let (tap, mut receiver) = queued_tap(8, Budget::new(16).unwrap(), 1);
        assert!(
            tap.send(Direction::ServerToClient, Bytes::from_static(b"1234"))
                .await
        );
        let pending = tap.send(Direction::ServerToClient, Bytes::from_static(b"5678"));
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut pending)
                .await
                .is_err()
        );
        assert_eq!(tap.session.used(), 4);
        assert_eq!(receiver.recv().await.unwrap().payload, b"1234"[..]);
        assert!(pending.await);
        assert_eq!(receiver.recv().await.unwrap().payload, b"5678"[..]);
        assert_eq!(tap.session.used(), 0);
        drop(receiver);
        assert!(
            !tap.send(Direction::ServerToClient, Bytes::from_static(b"x"))
                .await
        );
        assert_eq!(tap.global.used(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn sustained_pressure_times_out_and_cancellation_releases_queue_permits() {
        let (tap, mut receiver) = queued_tap(4, Budget::new(8).unwrap(), 2);
        assert!(
            tap.send(Direction::ServerToClient, Bytes::from_static(b"1234"))
                .await
        );
        assert!(
            !tap.send(Direction::ServerToClient, Bytes::from_static(b"x"))
                .await
        );
        assert_eq!(tap.session.used(), 4);
        drop(receiver.recv().await);
        assert!(
            tap.send(Direction::ServerToClient, Bytes::from_static(b"ok"))
                .await
        );
        drop(receiver.recv().await);
        assert_eq!(tap.global.used(), 0);
    }

    #[tokio::test]
    async fn shared_global_pressure_recovers_without_losing_packets() {
        let global = Budget::new(4).unwrap();
        let (first, mut first_rx) = queued_tap(8, Arc::clone(&global), 2);
        let (second, mut second_rx) = queued_tap(8, Arc::clone(&global), 2);
        assert!(
            first
                .send(Direction::ServerToClient, Bytes::from_static(b"1234"))
                .await
        );
        let pending = second.send(Direction::ServerToClient, Bytes::from_static(b"abcd"));
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut pending)
                .await
                .is_err()
        );
        assert_eq!(second.session.used(), 0);
        drop(first_rx.recv().await);
        assert!(pending.await);
        assert_eq!(second_rx.recv().await.unwrap().payload, b"abcd"[..]);
        assert_eq!(global.used(), 0);
    }

    #[tokio::test]
    async fn five_mib_budget_accepts_rdp_burst_and_rejects_oversized_packets() {
        let limits = IngestLimits::from_policy(&Default::default());
        limits.validate().unwrap();
        assert_eq!(limits.session_bytes, 5 * 1024 * 1024);
        let (tap, mut receiver) = queued_tap(
            limits.session_bytes,
            Budget::new(limits.global_bytes).unwrap(),
            limits.queue_packets,
        );
        for _ in 0..600 {
            assert!(
                tap.send(Direction::ServerToClient, Bytes::from(vec![0; 8192]))
                    .await
            );
        }
        assert_eq!(tap.session.used(), 600 * 8192);
        assert!(
            !tap.send(
                Direction::ServerToClient,
                Bytes::from(vec![0; 1024 * 1024 + 1])
            )
            .await
        );
        for _ in 0..600 {
            drop(receiver.recv().await);
        }
        assert_eq!(tap.global.used(), 0);
    }

    #[tokio::test]
    async fn cancelled_byte_waiter_releases_slot_and_close_wakes_waiter() {
        let (tap, mut receiver) = queued_tap(4, Budget::new(8).unwrap(), 2);
        assert!(
            tap.send(Direction::ServerToClient, Bytes::from_static(b"1234"))
                .await
        );
        {
            let pending = tap.send(Direction::ServerToClient, Bytes::from_static(b"x"));
            tokio::pin!(pending);
            assert!(
                tokio::time::timeout(Duration::from_millis(10), &mut pending)
                    .await
                    .is_err()
            );
        }
        assert_eq!(tap.sender.capacity(), 1);
        let pending = tap.send(Direction::ServerToClient, Bytes::from_static(b"x"));
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut pending)
                .await
                .is_err()
        );
        receiver.close();
        assert!(
            !tokio::time::timeout(Duration::from_millis(100), pending)
                .await
                .unwrap()
        );
        drop(receiver);
        assert_eq!(tap.global.used(), 0);
    }
}
