//! Gateway 单一下游入口：先持久 raw，再确认水位；缓存和派生观察失败不影响权威写入。

use std::sync::Arc;
use std::time::Duration;

use adms_rdaemon::recording_contract::{Direction, RawDecoder, TapEvent, TapKind, TapStart};
use adms_rdaemon::recording_transport as wire;
use adms_rdaemon::recordings_engine::resources::CommittedTapCache;
use anyhow::{Context, ensure};
use tokio::io::AsyncReadExt;

const SOCKET: &str = "/run/devicemanage/recordings-tap/tap.sock";

pub async fn serve(
    cache: Arc<CommittedTapCache>,
    worker: Arc<crate::worker::Worker>,
) -> anyhow::Result<()> {
    let path = std::path::Path::new(SOCKET);
    let listener = adms_rdaemon::gateway_tap::bind_ingest_listener(path)?;
    let slots = Arc::new(tokio::sync::Semaphore::new(128));
    loop {
        let (stream, _) = listener.accept().await?;
        if adms_rdaemon::gateway_tap::verify_peer(&stream, "adms-gateway").is_err() {
            continue;
        }
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let cache = Arc::clone(&cache);
        let worker = Arc::clone(&worker);
        tokio::spawn(async move {
            let _permit = permit;
            let mut stage = "handshake_read";
            let mut session = None;
            if let Err(error) = consume(stream, cache, worker, &mut stage, &mut session).await {
                let io_error = error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<std::io::Error>());
                tracing::warn!(
                    reason_code = "RAW_INGEST_FAILED",
                    stage,
                    session_id = ?session,
                    io_kind = ?io_error.map(std::io::Error::kind),
                    os_error = ?io_error.and_then(std::io::Error::raw_os_error),
                    "录像入口中断，实时会话必须 fail-closed"
                );
            }
        });
    }
}

async fn read_event(stream: &mut tokio::net::UnixStream) -> anyhow::Result<TapEvent> {
    read_initial_event(stream)
        .await?
        .context("录像事件意外结束")
}

// 只有尚未收到任何头字节的 EOF 是 socket 探针；半头、半正文仍然报错。
async fn read_initial_event(
    stream: &mut tokio::net::UnixStream,
) -> anyhow::Result<Option<TapEvent>> {
    let mut header = [0; 4];
    if stream.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut header[1..]).await?;
    let length = u32::from_be_bytes(header) as usize;
    ensure!(
        (50..=adms_rdaemon::recording_contract::MAX_TAP_FRAME_BYTES).contains(&length),
        "录像入口分帧超限"
    );
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    Ok(Some(TapEvent::decode(&bytes)?))
}

fn validate_start(event: &TapEvent, metadata: &TapStart) -> anyhow::Result<()> {
    metadata.context.validate()?;
    ensure!(
        event.kind == TapKind::SessionStart
            && !event.session.is_nil()
            && metadata.context.epoch == event.epoch
            && event.sequence == 0
            && metadata.next_frame == 0
            && metadata.next_chunk == 0,
        "录像入口必须从零水位启动"
    );
    Ok(())
}

async fn consume(
    mut stream: tokio::net::UnixStream,
    cache: Arc<CommittedTapCache>,
    worker: Arc<crate::worker::Worker>,
    stage: &mut &'static str,
    session_id: &mut Option<uuid::Uuid>,
) -> anyhow::Result<()> {
    let Some(start) =
        tokio::time::timeout(Duration::from_secs(5), read_initial_event(&mut stream)).await??
    else {
        tracing::debug!(reason_code = "INGEST_PROBE_CLOSED", "录像入口探针已关闭");
        return Ok(());
    };
    *stage = "handshake_validate";
    *session_id = Some(start.session);
    let metadata: TapStart = serde_json::from_slice(&start.payload)?;
    validate_start(&start, &metadata)?;
    *stage = "storage_open";
    let mut raw = worker.open_raw(&metadata.raw_capability).await?;
    let mut caching = cache.start(start.session, start.epoch, 0).is_ok();
    let session = start.session;
    let epoch = start.epoch;
    // 单槽覆盖旧观察值，控制面慢或不可用不会阻塞 raw ACK。
    let (progress, mut updates) = tokio::sync::watch::channel((0_u64, 0_u64, true));
    let observer = Arc::clone(&worker);
    tokio::spawn(async move {
        loop {
            let (chunk, frame, connected) = *updates.borrow_and_update();
            if observer
                .observe_tap(session, epoch, chunk, frame, connected)
                .await
                .is_err()
            {
                tracing::warn!(reason_code="TAP_PROGRESS_DEFERRED",session_id=%session, "派生水位等待控制面恢复");
            }
            if updates.changed().await.is_err() {
                break;
            }
        }
    });
    let mut decoder = RawDecoder::default();
    let result = async {
        *stage = "handshake_ack";
        wire::write_ack(&mut stream, 0, 0).await?;
        loop {
            *stage = "event_read";
            let event = tokio::time::timeout(Duration::from_secs(15), read_event(&mut stream)).await??;
            *stage = "event_validate";
            ensure!(event.session == session && event.epoch == epoch, "录像入口来源改变");
            let mut next_frame = raw.next_frame;
            let kind = match event.kind {
                TapKind::FrameBatch => {
                    ensure!(event.payload.len() <= wire::MAX_CHUNK_BYTES, "raw 块超限");
                    let frames = decoder.push(&event.payload)?;
                    decoder.finish()?;
                    if raw.next_chunk == 0 {
                        let first = frames.first().context("raw 上下文缺失")?;
                        ensure!(first.sequence == 0 && first.direction == Direction::Context, "raw 缺少首帧上下文");
                        let context = serde_json::from_slice::<adms_rdaemon::recording_contract::RecordingContext>(&first.payload)?;
                        context.validate()?;
                        ensure!(serde_json::to_value(context)? == serde_json::to_value(&metadata.context)?, "raw 上下文不匹配");
                    }
                    next_frame = frames.last().context("raw 帧缺失")?.sequence.checked_add(1).context("raw 帧耗尽")?;
                    ensure!(event.sequence == next_frame, "raw 来源序号不连续");
                    wire::APPEND
                }
                TapKind::DurableWatermark => {
                    ensure!(event.payload.is_empty() && event.sequence == next_frame, "raw 心跳水位无效");
                    wire::HEARTBEAT
                }
                TapKind::SessionEnd => {
                    ensure!(event.sequence == next_frame, "raw 结束水位无效");
                    match event.payload.as_slice() {
                        [1] if raw.next_chunk > 0 => wire::COMPLETE,
                        [0] => wire::FAIL,
                        _ => anyhow::bail!("raw 结束状态无效"),
                    }
                }
                _ => anyhow::bail!("录像入口事件顺序无效"),
            };
            let payload = if kind == wire::APPEND { event.payload.as_slice() } else { &[] };
            *stage = "storage_commit";
            tokio::time::timeout(Duration::from_secs(5), raw.send(kind, payload, next_frame)).await??;
            if kind == wire::APPEND && caching
                && cache.append(session, epoch, payload)
                    .and_then(|()| cache.seal(session, epoch, raw.next_chunk)).is_err() {
                    cache.discard(session);
                    caching = false;
                    tracing::warn!(reason_code="TAP_CACHE_DEGRADED",session_id=%session,"缓存不可用，派生任务改用已持久 raw");
            }
            progress.send_replace((raw.next_chunk, raw.next_frame, true));
            *stage = "durable_ack";
            wire::write_ack(&mut stream, raw.next_chunk, raw.next_frame).await?;
            if matches!(kind, wire::COMPLETE | wire::FAIL) { return Ok::<(), anyhow::Error>(()); }
        }
    }.await;
    progress.send_replace((raw.next_chunk, raw.next_frame, false));
    if result.is_err() {
        let next_frame = raw.next_frame;
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            raw.send(wire::FAIL, &[], next_frame),
        )
        .await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn empty_probe_eof_is_distinct_from_truncated_header_and_body() {
        use tokio::io::AsyncWriteExt;
        let (mut client, mut server) = tokio::net::UnixStream::pair().unwrap();
        client.shutdown().await.unwrap();
        assert!(read_initial_event(&mut server).await.unwrap().is_none());
        for bytes in [vec![0, 0], vec![0, 0, 0, 50, 1, 2]] {
            let (mut client, mut server) = tokio::net::UnixStream::pair().unwrap();
            client.write_all(&bytes).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(read_initial_event(&mut server).await.is_err());
        }
    }

    #[test]
    fn initial_zero_barrier_is_valid_but_resume_and_changed_epoch_are_rejected() {
        let context = adms_rdaemon::recording_contract::RecordingContext {
            version: 2,
            epoch: uuid::Uuid::new_v4(),
            protocol: "ssh".into(),
            width: 1024,
            height: 768,
            dpi: 96,
            argument_names: vec![],
            ready_id: "$ready".into(),
        };
        let mut start = TapStart {
            context,
            next_chunk: 0,
            next_frame: 0,
            raw_capability: "a".repeat(64),
        };
        let event = TapEvent {
            kind: TapKind::SessionStart,
            session: uuid::Uuid::new_v4(),
            epoch: start.context.epoch,
            sequence: 0,
            payload: vec![],
        };
        validate_start(&event, &start).unwrap();
        start.next_chunk = 1;
        assert!(validate_start(&event, &start).is_err());
        start.next_chunk = 0;
        start.context.epoch = uuid::Uuid::new_v4();
        assert!(validate_start(&event, &start).is_err());
    }
}
