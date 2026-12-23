//! 受限媒体 worker：所有明文只经过内存与匿名管道，密文对象由 StorageExecutor 封存。

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use adms_rdaemon::recording_contract::{Direction, RawDecoder};
use adms_rdaemon::recordings_engine::audit::{AuditEvent, AuditIndexEntry, AuditParser, EventKind};
use adms_rdaemon::recordings_engine::control::{
    Allocation, ClaimedJob, CommittedObject, ControlReply, ControlRequest,
};
use adms_rdaemon::recordings_engine::media::{
    Encoder, MediaUnit, Mp4Framer, fragment_timing, offset_fragment, validate_probe_frame,
};
use adms_rdaemon::recordings_engine::resources::{Budget, CommittedTapCache};
use anyhow::{Context, bail, ensure};
use base64::Engine;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;

use crate::recordings_manager::Config;

const IPC_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE: u64 = 2 * 1024 * 1024;
// 公开合成的 1×1 灰色 JPEG，启动探针必须实际覆盖解码路径。
const RENDERER_PROBE_JPEG: &str = "/9j/2wBDABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBD/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAAAP/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AP//Z";

struct ObjectSpan {
    end_frame: u64,
    start_ms: u64,
    duration_ms: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ParserSnapshot {
    version: u16,
    protocol: String,
    next_chunk: u64,
    next_frame: u64,
    last_timestamp: u64,
    parser: AuditParser,
}

pub struct Worker {
    config: Arc<Config>,
    control_secret: String,
    storage_secret: String,
    tap_cache: Arc<CommittedTapCache>,
    encoder_probes: tokio::sync::Mutex<std::collections::HashMap<String, bool>>,
    raw_prefetch: tokio::sync::Mutex<std::collections::VecDeque<(uuid::Uuid, u64, Vec<u8>)>>,
}

impl Worker {
    pub async fn open_raw(&self, capability: &str) -> anyhow::Result<crate::raw_ingest::RawIngest> {
        tokio::time::timeout(
            IPC_TIMEOUT,
            crate::raw_ingest::RawIngest::connect(
                &self.config.storage_socket_path,
                &self.storage_secret,
                capability,
            ),
        )
        .await?
    }

    pub fn new(config: Arc<Config>, tap_cache: Arc<CommittedTapCache>) -> anyhow::Result<Self> {
        Ok(Self {
            config,
            control_secret: read_credential("RECORDINGS_CONTROL_CREDENTIAL_PATH")?,
            storage_secret: read_credential("RECORDINGS_STORAGE_CREDENTIAL_PATH")?,
            tap_cache,
            encoder_probes: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            raw_prefetch: tokio::sync::Mutex::new(std::collections::VecDeque::new()),
        })
    }

    pub async fn observe_tap(
        &self,
        session: uuid::Uuid,
        epoch: uuid::Uuid,
        next_chunk: u64,
        next_frame: u64,
        connected: bool,
    ) -> anyhow::Result<()> {
        self.control(&ControlRequest::TapProgress {
            session,
            epoch,
            next_chunk,
            next_frame,
            connected,
        })
        .await?;
        Ok(())
    }

    async fn control(&self, request: &ControlRequest) -> anyhow::Result<Value> {
        let reply = exchange(
            &self.config.control_socket_path,
            &self.control_secret,
            &json!({"action":"version", "version":2, "request":request}),
        )
        .await?;
        let reply: ControlReply = serde_json::from_value(reply)?;
        if !reply.ok {
            let retryable = reply.error.as_deref() == Some("database_retryable");
            let database = retryable || reply.error.as_deref() == Some("database_unavailable");
            tracing::warn!(
                reason_code = if database { "CONTROL_DATABASE_FAILED" } else { "CONTROL_REQUEST_REJECTED" },
                action = request.action_name(), request_id = %reply.request_id, retryable,
                "录像控制面调用失败"
            );
            return Err(ControlFailure {
                retryable,
                database,
            }
            .into());
        }
        Ok(reply.data.unwrap_or(Value::Null))
    }

    async fn storage(&self, request: &Value) -> anyhow::Result<Value> {
        let reply = exchange(
            &self.config.storage_socket_path,
            &self.storage_secret,
            request,
        )
        .await?;
        ensure!(reply["ok"] == true, "录像存储请求失败");
        Ok(reply)
    }

    async fn raw_chunk(&self, job: &ClaimedJob, chunk: u64) -> anyhow::Result<Vec<u8>> {
        ensure!(chunk < job.chunk_count, "来源分块超出授权范围");
        {
            let mut cache = self.raw_prefetch.lock().await;
            if let Some(index) = cache
                .iter()
                .position(|entry| entry.0 == job.job && entry.1 == chunk)
            {
                let bytes = cache.remove(index).expect("已定位预取块").2;
                drop(cache);
                // 预取不延长已删除来源、保留期或任务租约的可读时间。
                self.control(&ControlRequest::SourceChunk {
                    job: job.job,
                    lease: job.lease,
                    chunk,
                })
                .await?;
                return Ok(bytes);
            }
            cache.retain(|entry| entry.0 != job.job);
        }
        if let Some(bytes) = self.tap_cache.get(job.session, chunk) {
            use sha2::{Digest, Sha256};
            let info = self
                .control(&ControlRequest::SourceChunk {
                    job: job.job,
                    lease: job.lease,
                    chunk,
                })
                .await?;
            let digest = Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            if info["sha256"].as_str() == Some(digest.as_str()) {
                return Ok(bytes);
            }
            self.tap_cache.discard(job.session);
        }
        let response = self
            .storage(
                &json!({"action":"open_read_batch", "capability":job.raw_capability, "sequence":chunk,
                    "count": (job.chunk_count.saturating_sub(chunk)).min(2)}),
            )
            .await;
        let reply = match response {
            Ok(reply) => reply,
            Err(_) => {
                // 长作业能力过期后只重新申请同一租约的来源，不放宽对象或保留期。
                let grant = self
                    .control(&ControlRequest::SourceGrant {
                        job: job.job,
                        lease: job.lease,
                    })
                    .await?;
                let capability = grant["capability"].as_str().context("来源授权响应无效")?;
                self.storage(
                    &json!({"action":"open_read_batch", "capability":capability, "sequence":chunk,
                        "count": (job.chunk_count.saturating_sub(chunk)).min(2)}),
                )
                .await?
            }
        };
        let chunks = reply["data"]["chunks"]
            .as_array()
            .context("录像批量响应无效")?;
        ensure!(!chunks.is_empty() && chunks.len() <= 2, "录像批量响应超限");
        let encoded = chunks[0].as_str().context("录像分块响应无效")?;
        let bytes = base64::engine::general_purpose::STANDARD.decode(encoded)?;
        ensure!(
            !bytes.is_empty() && bytes.len() <= 1024 * 1024,
            "录像分块超限"
        );
        if let Some(next) = chunks.get(1) {
            let prefetched = base64::engine::general_purpose::STANDARD
                .decode(next.as_str().context("预取块无效")?)?;
            ensure!(
                !prefetched.is_empty() && prefetched.len() <= 1024 * 1024,
                "预取块超限"
            );
            let mut cache = self.raw_prefetch.lock().await;
            while cache.len() >= 2 {
                cache.pop_front();
            }
            cache.push_back((job.job, chunk + 1, prefetched));
        }
        Ok(bytes)
    }

    async fn persist(
        &self,
        job: &ClaimedJob,
        kind: &str,
        sequence: u64,
        span: ObjectSpan,
        bytes: &[u8],
    ) -> anyhow::Result<uuid::Uuid> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= 16 * 1024 * 1024,
            "派生对象超限"
        );
        let existing = self.objects(job, kind, sequence).await?;
        if existing
            .first()
            .is_some_and(|object| object.sequence == sequence)
        {
            if kind == "INIT" {
                let grant = self
                    .control(&ControlRequest::DerivedGrant {
                        job: job.job,
                        lease: job.lease,
                        object: existing[0].id,
                    })
                    .await?;
                let count = grant["chunks"].as_u64().context("初始化段分块数缺失")?;
                ensure!((1..=32).contains(&count), "初始化段分块数超限");
                let mut original = Vec::new();
                for sequence in 0..count {
                    let reply=self.storage(&json!({"action":"open_read","capability":grant["capability"],"sequence":sequence})).await?;
                    original.extend(
                        base64::engine::general_purpose::STANDARD.decode(
                            reply["plaintextChunkBase64"]
                                .as_str()
                                .context("初始化段数据缺失")?,
                        )?,
                    );
                    ensure!(original.len() <= 16 * 1024 * 1024, "初始化段超限");
                }
                ensure!(original == bytes, "续转初始化段与当前代次不一致");
            }
            return Ok(existing[0].id);
        }
        let allocation: Allocation = serde_json::from_value(
            self.control(&ControlRequest::Allocate {
                job: job.job,
                lease: job.lease,
                kind: kind.into(),
                sequence,
                first_frame: 0,
                end_frame_exclusive: span.end_frame,
                start_ms: span.start_ms,
                duration_ms: span.duration_ms,
            })
            .await?,
        )?;
        let result = async {
            for (sequence, chunk) in bytes.chunks(512 * 1024).enumerate() {
                self.storage(&json!({"action":"append", "capability":allocation.capability,
                    "sequence":sequence, "data_base64":base64::engine::general_purpose::STANDARD.encode(chunk)})).await?;
            }
            self.storage(&json!({"action":"finish", "capability":allocation.capability,"state":"COMPLETED"})).await?;
            self.control(&ControlRequest::Commit { job:job.job, lease:job.lease, object:allocation.object }).await?;
            Ok::<uuid::Uuid, anyhow::Error>(allocation.object)
        }.await;
        if result.is_err() {
            let _ = self.storage(&json!({"action":"finish", "capability":allocation.capability,"state":"ABORTED"})).await;
        }
        result
    }

    async fn progress(&self, job: &ClaimedJob, chunk: u64, frame: u64) -> anyhow::Result<()> {
        let request = ControlRequest::Progress {
            job: job.job,
            lease: job.lease,
            chunk,
            frame,
        };
        retry_progress(|| self.control(&request)).await?;
        Ok(())
    }

    async fn objects(
        &self,
        job: &ClaimedJob,
        kind: &str,
        sequence: u64,
    ) -> anyhow::Result<Vec<CommittedObject>> {
        let value = self
            .control(&ControlRequest::Objects {
                job: job.job,
                lease: job.lease,
                kind: kind.into(),
                sequence,
            })
            .await?;
        let objects: Vec<CommittedObject> = serde_json::from_value(value)?;
        ensure!(objects.len() <= 128, "对象目录响应超限");
        Ok(objects)
    }

    async fn export(&self, job: &ClaimedJob) -> anyhow::Result<()> {
        let allocation: Allocation = serde_json::from_value(
            self.control(&ControlRequest::Allocate {
                job: job.job,
                lease: job.lease,
                kind: "EXPORT".into(),
                sequence: 0,
                first_frame: 0,
                end_frame_exclusive: job.next_frame,
                start_ms: 0,
                duration_ms: 0,
            })
            .await?,
        )?;
        let result = async {
            let mut next_chunk = 0;
            let initialization = self.objects(job, "INIT", 0).await?;
            ensure!(initialization.len() == 1 && initialization[0].sequence == 0, "导出初始化段无效");
            let mut objects = initialization;
            let mut next_segment = 0;
            let mut has_segment = false;
            loop {
              for object in &objects {
                if object.kind == "SEGMENT" {
                    ensure!(object.sequence == next_segment, "导出视频分段不连续");
                    next_segment += 1;
                    has_segment = true;
                }
                let grant = self.control(&ControlRequest::DerivedGrant { job:job.job, lease:job.lease, object:object.id }).await?;
                let capability = grant["capability"].as_str().context("导出读取能力缺失")?;
                let chunks = grant["chunks"].as_u64().context("导出分块数量缺失")?;
                ensure!(chunks <= 32, "导出来源分块超限");
                for sequence in 0..chunks {
                    self.storage(&json!({"action":"renew", "capability":allocation.capability})).await?;
                    let reply = self.storage(&json!({"action":"open_read", "capability":capability,"sequence":sequence})).await?;
                    let encoded = reply["plaintextChunkBase64"].as_str().context("导出来源无效")?;
                    self.storage(&json!({"action":"append", "capability":allocation.capability,
                        "sequence":next_chunk,"data_base64":encoded})).await?;
                    next_chunk += 1;
                }
              }
              objects = self.objects(job, "SEGMENT", next_segment).await?;
              if objects.is_empty() { break }
            }
            ensure!(has_segment, "导出视频没有分段");
            self.storage(&json!({"action":"finish", "capability":allocation.capability,"state":"COMPLETED"})).await?;
            self.control(&ControlRequest::Commit { job:job.job,lease:job.lease,object:allocation.object }).await?;
            Ok::<(), anyhow::Error>(())
        }.await;
        if result.is_err() {
            let _ = self.storage(&json!({"action":"finish", "capability":allocation.capability,"state":"ABORTED"})).await;
        }
        result
    }

    async fn parse(&self, job: &ClaimedJob) -> anyhow::Result<()> {
        let grant = self
            .control(&ControlRequest::ParserState {
                job: job.job,
                lease: job.lease,
            })
            .await?;
        let mut snapshot = if grant.is_null() {
            ParserSnapshot {
                version: 2,
                protocol: job.protocol.clone(),
                next_chunk: 0,
                next_frame: 0,
                last_timestamp: 0,
                parser: AuditParser::new(&job.protocol, self.config.policy.clipboard_max_bytes)?,
            }
        } else {
            let count = grant["chunks"].as_u64().context("解析状态分块数缺失")?;
            ensure!((1..=32).contains(&count), "解析状态分块数超限");
            let mut bytes = Vec::new();
            for sequence in 0..count {
                let part=self.storage(&json!({"action":"open_read","capability":grant["capability"],"sequence":sequence})).await?;
                bytes.extend(
                    base64::engine::general_purpose::STANDARD.decode(
                        part["plaintextChunkBase64"]
                            .as_str()
                            .context("解析状态数据缺失")?,
                    )?,
                );
                ensure!(bytes.len() <= 16 * 1024 * 1024, "解析状态超限");
            }
            serde_json::from_slice::<ParserSnapshot>(&bytes)?
        };
        ensure!(
            snapshot.version == 2
                && snapshot.protocol == job.protocol
                && snapshot.next_chunk <= job.chunk_count,
            "解析状态来源无效"
        );
        snapshot.parser.validate_state(
            &job.protocol,
            self.config.policy.clipboard_max_bytes,
            snapshot.next_frame,
        )?;
        let mut raw = RawDecoder::at_sequence(snapshot.next_frame);
        let started = tokio::time::Instant::now();
        let end = job.chunk_count.min(snapshot.next_chunk.saturating_add(64));
        for chunk in snapshot.next_chunk..end {
            let bytes = self.raw_chunk(job, chunk).await?;
            let mut command = Vec::new();
            let mut clipboard = Vec::new();
            for frame in raw.push(&bytes)? {
                snapshot.next_frame = frame.sequence + 1;
                snapshot.last_timestamp = frame.timestamp_ms;
                for event in snapshot.parser.consume(&frame)? {
                    if event.kind == EventKind::Clipboard {
                        clipboard.push(event);
                    } else {
                        command.push(event)
                    }
                }
            }
            self.progress(job, chunk + 1, snapshot.next_frame).await?;
            for (sequence, bytes) in snapshot.parser.take_file_parts() {
                self.persist(
                    job,
                    "AUDIT_FILE",
                    sequence,
                    ObjectSpan {
                        end_frame: snapshot.next_frame,
                        start_ms: snapshot
                            .last_timestamp
                            .saturating_sub(job.source_started_at_ms.max(0) as u64),
                        duration_ms: 0,
                    },
                    &bytes,
                )
                .await?;
            }
            self.persist_audit(job, chunk, snapshot.next_frame, command, clipboard)
                .await?;
            snapshot.next_chunk = chunk + 1;
            self.control(&ControlRequest::ConsumerProgress {
                job: job.job,
                lease: job.lease,
                chunk: snapshot.next_chunk,
                frame: snapshot.next_frame,
            })
            .await?;
            if started.elapsed() >= Duration::from_secs(5) {
                break;
            }
        }
        raw.finish()?;
        let complete = job.source_finished && snapshot.next_chunk == job.chunk_count;
        if complete {
            let remaining = snapshot
                .parser
                .finish(snapshot.next_frame, snapshot.last_timestamp);
            let (clipboard, command) = remaining
                .into_iter()
                .partition(|event| event.kind == EventKind::Clipboard);
            self.persist_audit(
                job,
                job.chunk_count,
                snapshot.next_frame,
                command,
                clipboard,
            )
            .await?;
        }
        if snapshot.next_frame > 0 {
            self.persist(
                job,
                "PARSER_CHECKPOINT",
                snapshot.next_chunk,
                ObjectSpan {
                    end_frame: snapshot.next_frame,
                    start_ms: 0,
                    duration_ms: 0,
                },
                &serde_json::to_vec(&snapshot)?,
            )
            .await?;
        }
        self.control(&ControlRequest::ParserProgress {
            job: job.job,
            lease: job.lease,
            complete,
        })
        .await?;
        Ok(())
    }

    async fn persist_audit(
        &self,
        job: &ClaimedJob,
        chunk: u64,
        next_frame: u64,
        command: Vec<AuditEvent>,
        clipboard: Vec<AuditEvent>,
    ) -> anyhow::Result<()> {
        let (files, command): (Vec<_>, Vec<_>) = command
            .into_iter()
            .partition(|event| event.kind == EventKind::File);
        for (kind, events) in [
            ("AUDIT_COMMAND", command),
            ("AUDIT_CLIPBOARD", clipboard),
            ("AUDIT_FILE", files),
        ] {
            let mut first = 0;
            let mut batch_number = 0_u64;
            while first < events.len() {
                let mut end = first;
                let mut length = 2;
                while end < events.len() {
                    let size = serde_json::to_vec(&events[end])?.len() + 1;
                    ensure!(size <= 2 * 1024 * 1024, "单个审计事件超限");
                    if end > first && (length + size > 2 * 1024 * 1024 || end - first >= 8192) {
                        break;
                    }
                    length += size;
                    end += 1;
                }
                let events = &events[first..end];
                let event_time = events
                    .iter()
                    .map(|event| event.timestamp_ms)
                    .min()
                    .unwrap_or(0);
                let offset = event_time.saturating_sub(job.source_started_at_ms.max(0) as u64);
                let body = serde_json::to_vec(events)?;
                ensure!(batch_number < 1000000, "审计批次数超限");
                let sequence = chunk
                    .checked_mul(1000000)
                    .and_then(|value| value.checked_add(batch_number))
                    .context("审计批次序号溢出")?;
                ensure!(
                    sequence < adms_rdaemon::recordings_engine::audit::FILE_PART_BASE,
                    "审计事件序号超限"
                );
                let object = self
                    .persist(
                        job,
                        kind,
                        sequence,
                        ObjectSpan {
                            end_frame: next_frame,
                            start_ms: offset,
                            duration_ms: 0,
                        },
                        &body,
                    )
                    .await?;
                for (batch, entries) in events.chunks(32).enumerate() {
                    let entries = entries
                        .iter()
                        .enumerate()
                        .map(|(ordinal, event)| {
                            AuditIndexEntry::from_event((batch * 32 + ordinal) as u32, event)
                        })
                        .collect();
                    self.control(&ControlRequest::AuditIndex {
                        job: job.job,
                        lease: job.lease,
                        object,
                        entries,
                    })
                    .await?;
                }
                first = end;
                batch_number += 1;
            }
        }
        Ok(())
    }

    /// 每个 generation 先真实短样本编码。工具列出编码器不视为设备可用。
    async fn probe_encoder(&self, encoder: Encoder) -> bool {
        let mut probes = self.encoder_probes.lock().await;
        if let Some(ready) = probes.get(encoder.name()) {
            return *ready;
        }
        let result = async {
            let args =
                encoder.arguments(&self.config.policy, self.config.hardware_device.as_deref())?;
            let mut child = Command::new(&self.config.ffmpeg_path)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            let encoder_diagnostic = observe_process(child.stderr.take());
            let mut input = child.stdin.take().context("编码探针缺少输入管道")?;
            let mut output = child.stdout.take().context("编码探针缺少输出管道")?;
            let mut renderer = Command::new(&self.config.renderer_path)
                .args([
                    self.config.policy.preview_width.to_string(),
                    self.config.policy.preview_height.to_string(),
                    self.config.policy.preview_fps.to_string(),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            let renderer_diagnostic = observe_process(renderer.stderr.take());
            let mut render_in = renderer.stdin.take().context("绘制探针缺少输入")?;
            let mut render_out = renderer.stdout.take().context("绘制探针缺少输出")?;
            let encode = adms_rdaemon::gateway_protocol::encode_instruction;
            let width = self.config.policy.preview_width.to_string();
            let height = self.config.policy.preview_height.to_string();
            let mut sample = encode("size", &["0", &width, &height])
                + &encode("img", &["0", "12", "0", "image/jpeg", "0", "0"])
                + &encode("blob", &["0", RENDERER_PROBE_JPEG])
                + &encode("end", &["0"]);
            for (band, value) in [32, 96, 160, 224].into_iter().enumerate() {
                let top = self.config.policy.preview_height as usize * band / 4;
                let bottom = self.config.policy.preview_height as usize * (band + 1) / 4;
                sample += &encode(
                    "rect",
                    &[
                        "0",
                        "0",
                        &top.to_string(),
                        &width,
                        &(bottom - top).to_string(),
                    ],
                );
                let value = value.to_string();
                sample += &encode("cfill", &["12", "0", &value, &value, &value, "255"]);
            }
            sample += &encode("sync", &["1000", "1"]);
            render_in.write_all(sample.as_bytes()).await?;
            render_in.shutdown().await?;
            drop(render_in);
            let feed = async {
                tokio::io::copy(&mut render_out, &mut input).await?;
                input.shutdown().await?;
                drop(input);
                Ok::<(), std::io::Error>(())
            };
            let drain = async {
                let mut parser = Mp4Framer::default();
                let mut buffer = [0; 65536];
                let mut fragment = false;
                let mut media = Vec::new();
                loop {
                    let count = output.read(&mut buffer).await?;
                    if count == 0 {
                        break;
                    }
                    ensure!(media.len() + count <= 2 * 1024 * 1024, "编码探针产物超限");
                    media.extend_from_slice(&buffer[..count]);
                    for unit in parser.push(&buffer[..count])? {
                        fragment |= matches!(unit, MediaUnit::Fragment(_));
                    }
                }
                parser.finish()?;
                ensure!(fragment, "编码探针没有视频片段");
                Ok::<_, anyhow::Error>(media)
            };
            let (fed, drained) = tokio::join!(feed, drain);
            use std::os::unix::process::ExitStatusExt;
            let render_status = renderer.wait().await?;
            let encoder_status = child.wait().await?;
            for (component, status, diagnostic) in [
                ("renderer", render_status, renderer_diagnostic),
                ("encoder", encoder_status, encoder_diagnostic),
            ] {
                let reason = diagnostic.await.ok().flatten();
                if !status.success() {
                    tracing::warn!(
                        component,
                        encoder = encoder.name(),
                        reason_code = reason.unwrap_or("MEDIA_PROBE_FAILED"),
                        exit_code = status.code(),
                        signal = status.signal(),
                        "媒体启动探针失败（原始诊断已抑制）"
                    );
                }
            }
            fed?;
            let media = drained?;
            ensure!(render_status.success(), "绘制器拒绝短样本");
            ensure!(encoder_status.success(), "编码器拒绝短样本");
            self.check_probe_color(&media).await?;
            Ok::<(), anyhow::Error>(())
        };
        let ready = matches!(
            tokio::time::timeout(Duration::from_secs(10), result).await,
            Ok(Ok(()))
        );
        probes.insert(encoder.name().to_string(), ready);
        ready
    }

    /// 合成单帧解码在编码进程退出后执行，内存和线程不叠加到媒体任务预算。
    async fn check_probe_color(&self, media: &[u8]) -> anyhow::Result<()> {
        let mut decoder = Command::new(&self.config.ffmpeg_path)
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-nostdin",
                "-threads",
                "1",
                "-filter_threads",
                "1",
                "-i",
                "pipe:0",
                "-an",
                "-frames:v",
                "1",
                "-c:v",
                "rawvideo",
                "-threads:v",
                "1",
                "-pix_fmt",
                "yuv420p",
                "-f",
                "rawvideo",
                "pipe:1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut input = decoder.stdin.take().context("颜色探针缺少输入")?;
        let output = decoder.stdout.take().context("颜色探针缺少输出")?;
        let width = self.config.policy.preview_width as usize;
        let height = self.config.policy.preview_height as usize;
        let limit = width * height * 3 / 2 + 1;
        let feed = async {
            input.write_all(media).await?;
            input.shutdown().await?;
            drop(input);
            Ok::<(), std::io::Error>(())
        };
        let read = async move {
            let mut frame = Vec::new();
            output.take(limit as u64).read_to_end(&mut frame).await?;
            Ok::<_, std::io::Error>(frame)
        };
        let (fed, decoded) = tokio::join!(feed, read);
        let status = decoder.wait().await?;
        fed?;
        ensure!(status.success(), "编码颜色探针解码失败");
        if let Err(error) = validate_probe_frame(&decoded?, width, height) {
            tracing::warn!(
                reason_code = "MEDIA_PROBE_COLOR_INVALID",
                "媒体颜色探针失败"
            );
            return Err(error);
        }
        Ok(())
    }

    async fn preview(&self, job: &ClaimedJob) -> anyhow::Result<()> {
        let mut selected = None;
        let candidates = job
            .encoder
            .map(|encoder| vec![encoder])
            .unwrap_or_else(|| Encoder::candidates(self.config.policy.encoder_policy));
        for encoder in candidates {
            if self.probe_encoder(encoder).await {
                selected = Some(encoder);
                break;
            }
        }
        let Some(encoder) = selected else {
            if job
                .encoder
                .is_some_and(|encoder| encoder != Encoder::Openh264)
                && self.config.policy.encoder_policy
                    == adms_rdaemon::recordings_engine::policy::EncoderPolicy::Auto
            {
                self.control(&ControlRequest::EncoderFailed {
                    job: job.job,
                    lease: job.lease,
                })
                .await?;
            }
            bail!("没有通过真实探针的编码器");
        };
        let name = serde_json::to_value(encoder)?
            .as_str()
            .context("编码器名称无效")?
            .to_string();
        self.control(&ControlRequest::SelectEncoder {
            job: job.job,
            lease: job.lease,
            encoder: name,
        })
        .await?;
        let mut renderer = Command::new(&self.config.renderer_path)
            .args([
                self.config.policy.preview_width.to_string(),
                self.config.policy.preview_height.to_string(),
                self.config.policy.preview_fps.to_string(),
                job.generated_ms.to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let renderer_diagnostic = observe_process(renderer.stderr.take());
        let mut render_in = renderer.stdin.take().context("渲染器缺少输入管道")?;
        let mut render_out = renderer.stdout.take().context("渲染器缺少输出管道")?;
        let mut codec = Command::new(&self.config.ffmpeg_path)
            .args(encoder.arguments(&self.config.policy, self.config.hardware_device.as_deref())?)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let encoder_diagnostic = observe_process(codec.stderr.take());
        let mut encoded = codec.stdout.take().context("编码器缺少输出管道")?;
        let mut codec_input = codec.stdin.take().context("编码器缺少输入管道")?;
        let pump = async {
            tokio::io::copy(&mut render_out, &mut codec_input).await?;
            codec_input.shutdown().await?;
            drop(codec_input);
            Ok::<(), anyhow::Error>(())
        };
        let latest = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let source_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reached_end = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let feed = async {
            let mut decoder = RawDecoder::default();
            let mut input_decoder = adms_rdaemon::gateway_protocol::Decoder::new();
            let mut output_decoder = adms_rdaemon::gateway_protocol::Decoder::new();
            let mut first_sync = None;
            let mut next_frame = 0;
            'source: for chunk in 0..job.chunk_count {
                let bytes = self.raw_chunk(job, chunk).await?;
                let frames = decoder.push(&bytes)?;
                if let Some(last) = frames.last() {
                    next_frame = last.sequence + 1;
                }
                self.progress(job, chunk + 1, next_frame).await?;
                latest.store(next_frame, std::sync::atomic::Ordering::Release);
                for frame in frames {
                    if frame.direction == Direction::Context {
                        ensure!(frame.sequence == 0, "录像上下文位置无效");
                        serde_json::from_slice::<adms_rdaemon::recording_contract::RecordingContext>(&frame.payload)?.validate()?;
                        continue;
                    }
                    // 两方向解析状态分离，只把客户端 mouse 注入绘制器。
                    if frame.direction == Direction::ServerToClient {
                        output_decoder.push_bytes(&frame.payload);
                        while let Some(instruction) = output_decoder.next_instruction()? {
                            let args: Vec<&str> =
                                instruction.args.iter().map(String::as_str).collect();
                            render_in
                                .write_all(
                                    adms_rdaemon::gateway_protocol::encode_instruction(
                                        &instruction.opcode,
                                        &args,
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            if instruction.opcode == "sync" {
                                let timestamp = instruction
                                    .args
                                    .first()
                                    .and_then(|value| value.parse::<u64>().ok())
                                    .context("媒体 sync 时钟无效")?;
                                let first = *first_sync.get_or_insert(timestamp);
                                if timestamp.saturating_sub(first) >= job.target_ms {
                                    reached_end.store(false, std::sync::atomic::Ordering::Release);
                                    break 'source;
                                }
                            }
                        }
                    } else {
                        input_decoder.push_bytes(&frame.payload);
                        while let Some(instruction) = input_decoder.next_instruction()? {
                            if instruction.opcode == "mouse"
                                && matches!(instruction.args.len(), 3 | 4)
                            {
                                // 浏览器鼠标的可选时间戳与 guacd 的 sync 不共用时钟。
                                let args: Vec<&str> =
                                    instruction.args[..3].iter().map(String::as_str).collect();
                                render_in
                                    .write_all(
                                        adms_rdaemon::gateway_protocol::encode_instruction(
                                            "mouse", &args,
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            }
                        }
                    }
                }
            }
            if reached_end.load(std::sync::atomic::Ordering::Acquire) {
                decoder.finish()?;
                ensure!(
                    input_decoder.is_complete() && output_decoder.is_complete(),
                    "媒体来源包含未完成的协议指令"
                );
            }
            render_in.shutdown().await?;
            drop(render_in);
            source_done.store(true, std::sync::atomic::Ordering::Release);
            Ok::<(), anyhow::Error>(())
        };
        let drain = async {
            let mut framer = Mp4Framer::default();
            let mut buffer = [0; 65536];
            ensure!(
                job.generated_ms
                    .is_multiple_of(u64::from(self.config.policy.segment_seconds) * 1000),
                "已发布视频边界不完整"
            );
            let mut segment =
                job.generated_ms / (u64::from(self.config.policy.segment_seconds) * 1000);
            loop {
                let count = encoded.read(&mut buffer).await?;
                if count == 0 {
                    break;
                }
                for unit in framer.push(&buffer[..count])? {
                    let (kind, sequence, start, length, bytes) = match unit {
                        MediaUnit::Initialization(bytes) => ("INIT", 0, 0, 0, bytes),
                        MediaUnit::Fragment(mut bytes) => {
                            let sequence = segment;
                            segment += 1;
                            offset_fragment(&mut bytes, job.generated_ms, sequence)?;
                            let (start, duration) = fragment_timing(&bytes)?;
                            if !reached_end.load(std::sync::atomic::Ordering::Acquire)
                                && duration < u64::from(self.config.policy.segment_seconds) * 1000
                            {
                                // 预热截断产生的尾部残段不发布，续转时由完整段替代。
                                continue;
                            }
                            ("SEGMENT", sequence, start, duration, bytes)
                        }
                    };
                    // 未有任何来源持久进度时，不发布初始化段。
                    while latest.load(std::sync::atomic::Ordering::Acquire) == 0 {
                        if source_done.load(std::sync::atomic::Ordering::Acquire) {
                            bail!("录像来源为空")
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    let end_frame = latest.load(std::sync::atomic::Ordering::Acquire);
                    self.persist(
                        job,
                        kind,
                        sequence,
                        ObjectSpan {
                            end_frame,
                            start_ms: start,
                            duration_ms: length,
                        },
                        &bytes,
                    )
                    .await?;
                }
            }
            framer.finish()?;
            Ok::<(), anyhow::Error>(())
        };
        let pipeline = tokio::try_join!(feed, drain, pump);
        let pipeline_failed = pipeline.is_err();
        let (renderer_failure, encoder_failure) = tokio::join!(
            finish_process(
                &mut renderer,
                renderer_diagnostic,
                job,
                "renderer",
                pipeline_failed
            ),
            finish_process(
                &mut codec,
                encoder_diagnostic,
                job,
                "encoder",
                pipeline_failed
            ),
        );
        // 控制面失败导致回收管道时，子进程退出属于级联，不能触发硬件回退或覆盖原始类别。
        if pipeline
            .as_ref()
            .err()
            .is_some_and(|error| error.downcast_ref::<ControlFailure>().is_some())
        {
            return pipeline.map(|_| ());
        }
        if encoder_failure.is_some()
            && encoder != Encoder::Openh264
            && self.config.policy.encoder_policy
                == adms_rdaemon::recordings_engine::policy::EncoderPolicy::Auto
        {
            self.control(&ControlRequest::EncoderFailed {
                job: job.job,
                lease: job.lease,
            })
            .await?;
        }
        let precise = renderer_failure
            .filter(|reason| !reason.ends_with("EXITED"))
            .or(encoder_failure.filter(|reason| !reason.ends_with("EXITED")));
        if let Some(reason) = precise {
            return Err(MediaFailure(reason).into());
        }
        pipeline?;
        if let Some(reason) = renderer_failure.or(encoder_failure) {
            return Err(MediaFailure(reason).into());
        }
        self.control(&ControlRequest::MediaProgress {
            job: job.job,
            lease: job.lease,
            complete: reached_end.load(std::sync::atomic::Ordering::Acquire),
        })
        .await?;
        Ok(())
    }

    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        let budget = Budget::new(self.config.max_threads)?;
        let _runtime_permit = budget.reserve(1).context("录像解析预算不足")?;
        let mut encoder_ready = false;
        for encoder in Encoder::candidates(self.config.policy.encoder_policy) {
            if self.probe_encoder(encoder).await {
                encoder_ready = true;
                break;
            }
        }
        ensure!(encoder_ready, "录像编码依赖未通过启动真实探针");
        let descriptors = Arc::new(tokio::sync::Semaphore::new(self.config.max_queued_jobs));
        let (stop, _) = tokio::sync::watch::channel(false);
        // parse 保留独立计算份额，媒体任务在剩余预算准入，不启动额外固定线程池。
        let mut tasks = tokio::task::JoinSet::new();
        let heartbeat_worker = Arc::clone(&self);
        tasks.spawn(async move {
            loop {
                if heartbeat_worker
                    .control(&ControlRequest::Heartbeat)
                    .await
                    .is_err()
                {
                    tracing::warn!(
                        reason_code = "recordings_heartbeat_failed",
                        "录像控制面心跳失败"
                    );
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        });
        let mut kinds = vec!["PARSE", "EXPORT"];
        kinds.extend(std::iter::repeat_n(
            "PREVIEW",
            (self.config.max_threads - 1) / Encoder::Openh264.thread_cost(),
        ));
        for kind in kinds {
            let worker = Arc::clone(&self);
            let budget = Arc::clone(&budget);
            let descriptors = Arc::clone(&descriptors);
            let mut shutdown = stop.subscribe();
            tasks.spawn(async move {
                loop {
                    if *shutdown.borrow() { return Ok(()) }
                    let _permit = if kind == "PREVIEW" {
                        let Some(permit) = budget.reserve(Encoder::Openh264.thread_cost()) else {
                            tokio::time::sleep(Duration::from_secs(1)).await; continue;
                        };
                        Some(permit)
                    } else { None };
                    let Ok(descriptor) = Arc::clone(&descriptors).try_acquire_owned() else {
                        drop(_permit);
                        tokio::time::sleep(Duration::from_secs(1)).await; continue;
                    };
                    let claim = worker.control(&ControlRequest::Claim { kind:kind.into() }).await;
                    let Ok(data) = claim else {
                        drop(_permit); drop(descriptor);
                        tokio::time::sleep(Duration::from_secs(5)).await; continue;
                    };
                    if data.is_null() {
                        drop(_permit); drop(descriptor);
                        tokio::time::sleep(Duration::from_secs(2)).await; continue;
                    }
                    let job: ClaimedJob = serde_json::from_value(data)?;
                    let heartbeat = async {
                        loop {
                            tokio::time::sleep(Duration::from_secs(20)).await;
                            worker.control(&ControlRequest::Renew { job:job.job, lease:job.lease }).await?;
                        }
                        #[allow(unreachable_code)]
                        Ok::<(), anyhow::Error>(())
                    };
                    let compute = async {
                        match kind {
                            "PARSE" => worker.parse(&job).await,
                            "PREVIEW" => worker.preview(&job).await,
                            _ => worker.export(&job).await,
                        }
                    };
                    let outcome = tokio::select! {
                        result = compute => result,
                        result = heartbeat => result,
                        _ = shutdown.changed() => {
                            worker.raw_prefetch.lock().await.retain(|entry| entry.0 != job.job);
                            let _ = worker.control(&ControlRequest::Release { job:job.job, lease:job.lease }).await;
                            return Ok(());
                        },
                        _ = tokio::time::sleep(Duration::from_secs(24 * 3600)) => Err(anyhow::anyhow!("录像任务超时")),
                    };
                    worker.raw_prefetch.lock().await.retain(|entry| entry.0 != job.job);
                    let error_code = outcome.err().map(|error| task_error_code(&error).to_string());
                    if error_code.is_some() {
                        tracing::warn!(reason_code = error_code.as_deref(), job_id = %job.job,
                            generation_id = %job.generation, kind, "录像任务失败");
                    }
                    let _ = worker.control(&ControlRequest::Finish { job:job.job, lease:job.lease, error_code }).await;
                }
                #[allow(unreachable_code)]
                Ok::<(), anyhow::Error>(())
            });
        }
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
            stopped = tasks.join_next() => {
                let joined = stopped.context("录像 worker 缺失")?;
                joined.context("录像 worker 意外停止")??;
            },
        }
        let _ = stop.send(true);
        // 给受限 IPC 留出归还租约时间，随后取消空闲循环与心跳。
        let _ = tokio::time::timeout(Duration::from_secs(6), async {
            while tasks.len() > 1 {
                let _ = tasks.join_next().await;
            }
        })
        .await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

/// 子进程诊断持续排空，最多保留 8 KiB 用于内部分类；绝不输出原始 stderr 或来源正文。
fn observe_process(
    stderr: Option<tokio::process::ChildStderr>,
) -> tokio::task::JoinHandle<Option<&'static str>> {
    tokio::spawn(async move {
        let mut stderr = stderr?;
        let mut sample = Vec::new();
        let mut buffer = [0; 1024];
        while let Ok(count) = stderr.read(&mut buffer).await {
            if count == 0 {
                break;
            }
            if sample.len() + count > 8192 {
                sample.drain(..sample.len() + count - 8192);
            }
            sample.extend_from_slice(&buffer[..count]);
        }
        process_reason(&sample)
    })
}

fn process_reason(sample: &[u8]) -> Option<&'static str> {
    let text = String::from_utf8_lossy(sample);
    // 具体边界错误优先于 handler 的汇总失败；不把子进程原文带入日志或数据库。
    for (marker, reason) in [
        ("RM_BUFFER_SIZE_INVALID", "RENDERER_BUFFER_SIZE_INVALID"),
        (
            "RM_BUFFER_BUDGET_EXCEEDED",
            "RENDERER_BUFFER_BUDGET_EXCEEDED",
        ),
        ("RM_BUFFER_ALLOC_FAILED", "RENDERER_BUFFER_ALLOC_FAILED"),
        ("RM_IMAGE_DATA_INVALID", "RENDERER_IMAGE_DATA_INVALID"),
        ("RM_IMAGE_DATA_TOO_LARGE", "RENDERER_IMAGE_DATA_TOO_LARGE"),
        ("RM_LAYER_CYCLE", "RENDERER_LAYER_CYCLE"),
        ("RM_LAYER_INVALID", "RENDERER_LAYER_INVALID"),
        ("RM_CAIRO_FAILED", "RENDERER_CAIRO_FAILED"),
        ("RM_PROTOCOL_INVALID", "RENDERER_PROTOCOL_INVALID"),
        ("RM_RESOURCE_LIMIT_FAILED", "RENDERER_RESOURCE_LIMIT_FAILED"),
        ("RM_RENDER_BLOB_FAILED", "RENDERER_BLOB_HANDLER_FAILED"),
        ("RM_RENDER_IMG_FAILED", "RENDERER_IMAGE_HANDLER_FAILED"),
        ("RM_RENDER_END_FAILED", "RENDERER_END_HANDLER_FAILED"),
        ("RM_RENDER_MOUSE_FAILED", "RENDERER_MOUSE_HANDLER_FAILED"),
        ("RM_TIMELINE_LIMIT", "RENDERER_TIMELINE_LIMIT"),
        ("RM_RENDER_SYNC_FAILED", "RENDERER_SYNC_HANDLER_FAILED"),
        ("RM_RENDER_CURSOR_FAILED", "RENDERER_CURSOR_HANDLER_FAILED"),
        ("RM_RENDER_COPY_FAILED", "RENDERER_COPY_HANDLER_FAILED"),
        (
            "RM_RENDER_TRANSFER_FAILED",
            "RENDERER_TRANSFER_HANDLER_FAILED",
        ),
        ("RM_RENDER_SIZE_FAILED", "RENDERER_SIZE_HANDLER_FAILED"),
        ("RM_RENDER_RECT_FAILED", "RENDERER_RECT_HANDLER_FAILED"),
        ("RM_RENDER_CFILL_FAILED", "RENDERER_CFILL_HANDLER_FAILED"),
        ("RM_RENDER_MOVE_FAILED", "RENDERER_MOVE_HANDLER_FAILED"),
        ("RM_RENDER_SHADE_FAILED", "RENDERER_SHADE_HANDLER_FAILED"),
        (
            "RM_RENDER_DISPOSE_FAILED",
            "RENDERER_DISPOSE_HANDLER_FAILED",
        ),
    ] {
        if text.contains(marker) {
            return Some(reason);
        }
    }
    if text.contains("RM_UNSUPPORTED_OPCODE") {
        Some("RENDERER_UNSUPPORTED_OPCODE")
    } else if text.contains("RM_INVALID_ARGUMENT") {
        Some("RENDERER_INVALID_ARGUMENT")
    } else if text.contains("RM_RENDER_HANDLER_FAILED") || text.contains("RM_RENDER_FAILED") {
        Some("RENDERER_DRAW_FAILED")
    } else if text.contains("Unknown encoder") {
        Some("ENCODER_UNAVAILABLE")
    } else if text.contains("No device") || text.contains("Cannot load libcuda") {
        Some("ENCODER_DEVICE_UNAVAILABLE")
    } else if text.contains("Invalid data") {
        Some("MEDIA_INVALID_DATA")
    } else {
        None
    }
}

#[derive(Debug, thiserror::Error)]
#[error("媒体任务失败：{0}")]
struct MediaFailure(&'static str);

async fn finish_process(
    child: &mut tokio::process::Child,
    mut diagnostic: tokio::task::JoinHandle<Option<&'static str>>,
    job: &ClaimedJob,
    component: &'static str,
    pipeline_failed: bool,
) -> Option<&'static str> {
    use std::os::unix::process::ExitStatusExt;
    // 管道出错后先给真正失败方退出机会，再回收仍存活的同伴进程。
    let wait = Duration::from_secs(if pipeline_failed { 1 } else { 5 });
    let status = match tokio::time::timeout(wait, child.wait()).await {
        Ok(Ok(status)) => Some(status),
        _ => {
            let _ = child.kill().await;
            child.wait().await.ok()
        }
    };
    let reason = match tokio::time::timeout(Duration::from_secs(1), &mut diagnostic).await {
        Ok(Ok(reason)) => reason,
        _ => {
            diagnostic.abort();
            None
        }
    };
    let success = status.is_some_and(|status| status.success());
    if success && reason.is_none() {
        return None;
    }
    let reason = reason.unwrap_or(if component == "renderer" {
        "RENDERER_EXITED"
    } else {
        "ENCODER_EXITED"
    });
    tracing::warn!(reason_code=reason,job_id=%job.job,generation_id=%job.generation,component,
        exit_code=status.and_then(|status| status.code()),signal=status.and_then(|status| status.signal()),
        "媒体子进程失败（原始诊断已抑制）");
    Some(reason)
}

#[derive(Debug, thiserror::Error)]
#[error("录像控制面调用失败")]
struct ControlFailure {
    retryable: bool,
    database: bool,
}

/// 只重试可幂等的单调进度，最多三次；每次重新签名，权限拒绝及不确定传输失败不重试。
async fn retry_progress<F, Fut>(mut send: F) -> anyhow::Result<Value>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Value>>,
{
    for attempt in 0..3 {
        match send().await {
            Ok(value) => return Ok(value),
            Err(error) => {
                if attempt == 2
                    || !error
                        .downcast_ref::<ControlFailure>()
                        .is_some_and(|failure| failure.retryable)
                {
                    return Err(error);
                }
                tokio::time::sleep(Duration::from_millis(50 << attempt)).await;
            }
        }
    }
    unreachable!("有限进度重试必须返回")
}

fn task_error_code(error: &anyhow::Error) -> &'static str {
    if let Some(failure) = error.downcast_ref::<ControlFailure>() {
        return if failure.database {
            "CONTROL_DATABASE_FAILED"
        } else {
            "CONTROL_REQUEST_REJECTED"
        };
    }
    if let Some(failure) = error.downcast_ref::<MediaFailure>() {
        return failure.0;
    }
    if let Some(io) = error.downcast_ref::<std::io::Error>() {
        return match io.kind() {
            std::io::ErrorKind::BrokenPipe => "MEDIA_BROKEN_PIPE",
            std::io::ErrorKind::TimedOut => "MEDIA_IO_TIMEOUT",
            std::io::ErrorKind::NotFound => "MEDIA_DEPENDENCY_MISSING",
            std::io::ErrorKind::PermissionDenied => "MEDIA_PERMISSION_DENIED",
            _ => "MEDIA_IO_FAILED",
        };
    }
    if error.downcast_ref::<serde_json::Error>().is_some() {
        return "MEDIA_CONTRACT_INVALID";
    }
    if error
        .downcast_ref::<tokio::time::error::Elapsed>()
        .is_some()
    {
        return "MEDIA_IPC_TIMEOUT";
    }
    "MEDIA_TASK_FAILED"
}

fn read_credential(name: &str) -> anyhow::Result<String> {
    let path = std::env::var(name).context("录像执行面凭据路径未注入")?;
    let secret = std::fs::read_to_string(path).context("录像执行面凭据无法读取")?;
    let secret = secret.trim().to_string();
    ensure!(secret.len() >= 32, "录像执行面凭据长度无效");
    Ok(secret)
}

async fn exchange<T: serde::Serialize>(
    path: &Path,
    secret: &str,
    request: &T,
) -> anyhow::Result<Value> {
    let payload = adms_rdaemon::ipc_signing::sign_envelope(secret, request)?;
    let signed: Value = serde_json::from_slice(&payload)?;
    tokio::time::timeout(IPC_TIMEOUT, async {
        let mut stream = UnixStream::connect(path).await?;
        stream.write_all(&payload).await?;
        let mut reader = BufReader::new(stream).take(MAX_RESPONSE + 1);
        let mut bytes = Vec::new();
        reader.read_until(b'\n', &mut bytes).await?;
        ensure!(
            !bytes.is_empty() && bytes.len() as u64 <= MAX_RESPONSE && bytes.ends_with(b"\n"),
            "执行面响应边界无效"
        );
        let response: Value = serde_json::from_slice(&bytes)?;
        // 存储线路尚无关联字段；管理协议强制核对，拒绝串线或过期响应。
        if signed["request"]["action"].as_str() == Some("version") {
            ensure!(
                response.get("requestId") == signed.get("requestId"),
                "执行面响应编号不匹配"
            );
        }
        Ok::<Value, anyhow::Error>(response)
    })
    .await
    .context("执行面请求超时")?
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    #[tokio::test]
    async fn progress_retries_only_confirmed_database_aborts_with_a_bound() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let result = retry_progress(|| {
            let attempt = calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::future::ready(if attempt < 2 {
                Err(ControlFailure {
                    retryable: true,
                    database: true,
                }
                .into())
            } else {
                Ok(Value::Null)
            })
        })
        .await;
        assert!(result.is_ok());
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 3);
        for retryable in [false, true] {
            calls.store(0, std::sync::atomic::Ordering::Relaxed);
            let error = retry_progress(|| {
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                std::future::ready(Err(ControlFailure {
                    retryable,
                    database: true,
                }
                .into()))
            })
            .await
            .unwrap_err();
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::Relaxed),
                if retryable { 3 } else { 1 }
            );
            assert_eq!(task_error_code(&error), "CONTROL_DATABASE_FAILED");
        }
        assert_eq!(
            task_error_code(
                &ControlFailure {
                    retryable: false,
                    database: false,
                }
                .into()
            ),
            "CONTROL_REQUEST_REJECTED"
        );
    }

    #[test]
    fn renderer_boundary_reasons_override_generic_pipeline_failure() {
        for marker in [
            "BUFFER_SIZE_INVALID",
            "BUFFER_BUDGET_EXCEEDED",
            "BUFFER_ALLOC_FAILED",
            "IMAGE_DATA_INVALID",
            "IMAGE_DATA_TOO_LARGE",
            "LAYER_CYCLE",
            "LAYER_INVALID",
            "CAIRO_FAILED",
            "PROTOCOL_INVALID",
            "RESOURCE_LIMIT_FAILED",
        ] {
            let sample = format!("私密内容 RM_{marker}\nRM_RENDER_END_FAILED\n");
            let reason = process_reason(sample.as_bytes()).unwrap();
            assert_eq!(reason, format!("RENDERER_{marker}"));
            assert_eq!(task_error_code(&MediaFailure(reason).into()), reason);
        }
    }

    #[test]
    fn task_errors_preserve_safe_failure_classes() {
        let reason = process_reason(b"private payload RM_INVALID_ARGUMENT secret").unwrap();
        assert_eq!(
            task_error_code(&MediaFailure(reason).into()),
            "RENDERER_INVALID_ARGUMENT"
        );
        assert_eq!(process_reason(b"unrecognized private payload"), None);
        let error = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            .context("不允许出现在日志中的正文");
        assert_eq!(task_error_code(&error), "MEDIA_BROKEN_PIPE");
        assert_eq!(
            task_error_code(&anyhow::anyhow!("私密正文")),
            "MEDIA_TASK_FAILED"
        );
    }
}
