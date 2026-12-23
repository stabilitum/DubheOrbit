//! 录像控制面：执行器只领取受限任务和对象能力，不连接主库，不持有 KEK。

use base64::Engine;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::AppError;
use crate::recordings_engine::control::ControlRequest;
use crate::service::storage_executor::StorageExecutorService;
use crate::state::AppState;
use crate::time::now_epoch_millis;

#[cfg(unix)]
const CONTROL_SOCKET: &str = "/run/devicemanage/recordings-control/control.sock";

async fn authorized_chunk<T, F>(
    read: impl Future<Output = Result<Option<T>, AppError>>,
    check: impl Fn() -> F,
) -> Result<Option<T>, AppError>
where
    F: Future<Output = Result<(), AppError>>,
{
    check().await?;
    let item = read.await?;
    if item.is_some() {
        // 存储返回前可能已发生撤权，不能把在途分块交给 HTTP 响应体。
        check().await?;
    }
    Ok(item)
}

/// HTTP 响应体由中间件之外的任务轮询，每次读取都恢复同一身份上下文并重验权限。
/// 会话失效、撤权或上下文不匹配时，结束下载，不再向存储申请下一块。
pub(crate) fn guarded_download<S, T>(
    state: AppState,
    principal: crate::domain::iam::AuthorizedPrincipal,
    api: &'static str,
    source: S,
) -> Result<impl futures_util::Stream<Item = Result<T, AppError>>, AppError>
where
    S: futures_util::Stream<Item = Result<T, AppError>>,
{
    use crate::security::audit_context;
    use crate::service::{auth::AuthService, iam::IamService};
    use futures_util::TryStreamExt;
    let context = audit_context::current()
        .filter(|ctx| {
            ctx.tenant_id.is_some()
                && ctx.tenant_id == principal.tenant_id
                && ctx.actor_id == principal.user_id
        })
        .ok_or(AppError::Unauthorized)?;
    Ok(futures_util::stream::try_unfold(
        (state, principal, context, Box::pin(source)),
        move |(state, principal, context, mut source)| async move {
            let item = audit_context::scope(context.clone(), async {
                authorized_chunk(source.try_next(), || async {
                    let session = AuthService::new(state.clone())
                        .current_session_by_hash(&principal.session_id)
                        .await?;
                    if session.user_id != principal.user_id
                        || session.tenant_id != principal.tenant_id
                        || !IamService::new(state.clone())
                            .has_api_grant(&principal, api)
                            .await?
                    {
                        return Err(AppError::Forbidden("下载授权已失效".into()));
                    }
                    Ok(())
                })
                .await
            })
            .await?;
            Ok(item.map(|data| (data, (state, principal, context, source))))
        },
    ))
}

pub fn spawn(state: AppState) {
    #[cfg(unix)]
    if state.config.recordings_manager.policy.enabled {
        tokio::spawn(async move {
            if serve(state).await.is_err() {
                tracing::error!(
                    reason_code = "recordings_control_stopped",
                    "录像控制服务停止"
                );
            }
        });
    }
    #[cfg(not(unix))]
    let _ = state;
}

#[cfg(unix)]
async fn serve(state: AppState) -> anyhow::Result<()> {
    use crate::plugin::gateway_control::{assign_group, resolve_group_gid, resolve_user_uid};
    use crate::recordings_engine::control::{ControlReply, verify};
    use std::collections::HashMap;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let path = std::path::Path::new(CONTROL_SOCKET);
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("控制目录缺失"))?;
    let metadata = std::fs::symlink_metadata(parent)?;
    anyhow::ensure!(
        metadata.is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.permissions().mode() & 0o027 == 0,
        "录像控制目录不安全"
    );
    if path.exists() {
        anyhow::ensure!(
            std::fs::symlink_metadata(path)?.file_type().is_socket(),
            "录像控制路径不是 socket"
        );
        tokio::fs::remove_file(path).await?;
    }
    let credential = std::env::var("RECORDINGS_CONTROL_CREDENTIAL_PATH")?;
    let secret = std::fs::read_to_string(credential)?.trim().to_string();
    anyhow::ensure!(secret.len() >= 32, "录像控制签名凭据无效");
    let uid = resolve_user_uid("adms-recordings")?;
    let listener = tokio::net::UnixListener::bind(path)?;
    assign_group(path, resolve_group_gid("adms-recordings-client")?)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    let nonces = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let limiter = Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() else {
            continue;
        };
        if stream.peer_cred()?.uid() != uid {
            continue;
        }
        let state = state.clone();
        let nonces = Arc::clone(&nonces);
        let secret = secret.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader).take(16385);
            let mut bytes = Vec::new();
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                reader.read_until(b'\n', &mut bytes),
            )
            .await;
            if !matches!(read, Ok(Ok(1..=16384))) || !bytes.ends_with(b"\n") {
                return;
            }
            let verified = verify(
                &bytes,
                &secret,
                crate::ipc_signing::now_seconds(),
                &mut *nonces.lock().await,
            );
            let Ok((request_id, request)) = verified else {
                return;
            };
            let action = request.action_name();
            let result = match request {
                ControlRequest::Version {
                    version: 2,
                    request,
                } => dispatch(&state, *request).await,
                _ => Err(AppError::Unauthorized),
            };
            let reply = match result {
                Ok(data) => ControlReply {
                    ok: true,
                    request_id,
                    error: None,
                    data: Some(data),
                },
                Err(error) => {
                    let sqlstate = match &error {
                        AppError::DatabaseContext { sqlstate, .. } => sqlstate.as_deref(),
                        _ => None,
                    };
                    let retryable = matches!(sqlstate, Some("40P01" | "40001"));
                    let error_kind = match &error {
                        AppError::Unauthorized | AppError::Forbidden(_) => "authorization",
                        AppError::BadRequest(_) => "invalid_request",
                        AppError::NotFound(_) => "not_found",
                        AppError::Conflict(_) => "state_conflict",
                        AppError::Database(_) | AppError::DatabaseContext { .. } => "database",
                        AppError::ServiceUnavailable => "unavailable",
                        _ => "internal",
                    };
                    tracing::warn!(reason_code = "recordings_control_rejected", action, error_kind,
                        sqlstate = sqlstate.unwrap_or("unknown"), retryable, request_id = %request_id,
                        "录像管理请求被拒绝");
                    ControlReply {
                        ok: false,
                        request_id,
                        error: Some(
                            if retryable {
                                "database_retryable"
                            } else if error_kind == "database" {
                                "database_unavailable"
                            } else {
                                "request_rejected"
                            }
                            .into(),
                        ),
                        data: None,
                    }
                }
            };
            if let Ok(mut payload) = serde_json::to_vec(&reply) {
                payload.push(b'\n');
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    writer.write_all(&payload),
                )
                .await;
            }
        });
    }
}

/// Gateway 关闭录像后登记持久任务；领取扫描会再次补登，恢复不依赖 SessionEnd。
pub async fn enqueue_finished(state: &AppState) -> Result<(), AppError> {
    if !state.config.recordings_manager.policy.enabled {
        return Ok(());
    }
    // 完成通知可能随进程中断丢失；只有执行面确认封存才能补全控制面状态。
    let sealed_candidates=state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_,(String,Uuid)>(
        "SELECT recording.recording_id,recording.storage_operation_id FROM remote_recordings AS recording LEFT JOIN remote_sessions AS session ON (session.tenant_id,session.session_id)=(recording.tenant_id,recording.session_id) WHERE recording.state IN ('STARTING','RECORDING') AND (session.session_id IS NULL OR session.state IN ('CLOSED','FAILED') OR session.expires_at<$1) ORDER BY recording.created_at LIMIT 16"
    ).bind(now_epoch_millis()).fetch_all(conn).await.map_err(AppError::from)
    }).await?;
    for (recording, operation) in sealed_candidates {
        let result = async {
            if let Ok(sealed) = StorageExecutorService::sealed_recording_info(operation).await {
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query("SELECT api.recordings_v2_reconcile_sealed($1,$2,$3)")
                            .bind(&recording)
                            .bind(sealed.finished_at_ms)
                            .bind(now_epoch_millis())
                            .execute(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?;
            } else if let Ok(source) = StorageExecutorService::recording_state(operation).await
                && (matches!(source.state.as_str(), "FAILED" | "ABORTED" | "DELETED")
                    || (source.state == "OPEN"
                        && source.capability_expires_at_ms <= now_epoch_millis()))
            {
                // 仅确认写入已不可继续才终结；已有审计保留为部分覆盖，不伪造完整末尾。
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query("SELECT api.recordings_v2_source_incomplete($1,$2)")
                            .bind(&recording)
                            .bind(now_epoch_millis())
                            .execute(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?;
                tracing::warn!(reason_code="recordings_source_incomplete",recording_id=%recording,
                "来源未封存且写入已终止，录像标记为不完整");
            }
            Ok::<(), AppError>(())
        }
        .await;
        if result.is_err() {
            tracing::warn!(reason_code="recording_reconcile_failed",recording_id=%recording,
                "单条录像封存状态同步失败，继续其他录像");
        }
    }
    let rows = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (String, Uuid, bool)>(
        "SELECT recording_id,storage_operation_id,finished_at IS NOT NULL FROM remote_recordings AS recording WHERE state IN ('RECORDING','PENDING_REPLICATION', 'COMPLETED') AND (NOT EXISTS (SELECT 1 FROM recording_generations WHERE recording_id = recording.recording_id) OR (recording.finished_at IS NOT NULL AND EXISTS(SELECT 1 FROM recording_generations WHERE recording_id=recording.recording_id AND NOT source_finished))) AND NOT EXISTS (SELECT 1 FROM recording_tombstones WHERE recording_id=recording.recording_id) ORDER BY created_at LIMIT 64",
    ).fetch_all(conn).await.map_err(AppError::from)
    }).await?;
    if rows.is_empty() {
        return Ok(());
    }
    let policies = StorageExecutorService::configuration().await?;
    let days = |namespace: &str| -> Result<Option<i32>, AppError> {
        policies
            .policies
            .iter()
            .find(|policy| {
                policy.namespace == namespace && policy.name == format!("{namespace}-default")
            })
            .map(|policy| policy.retention_days)
            .ok_or(AppError::Internal)
    };
    for (recording, operation, finished) in rows {
        // raw 生命周期由存储创建时的策略决定，不用当前策略重新计算旧对象期限。
        let result = async {
            let source = StorageExecutorService::recording_state(operation).await?;
            if finished && source.state != "COMPLETED" {
                return Ok::<(), AppError>(());
            }
            if source.state == "COMPLETED" {
                // 只有存储确认来源已封存且未到期，才允许媒体任务使用最终期限。
                StorageExecutorService::inspect_sealed(operation).await?;
            } else if source.state != "OPEN"
                || source.capability_expires_at_ms <= now_epoch_millis()
            {
                return Ok::<(), AppError>(());
            }
            // 活跃 raw 尚未开始封存后的保留倒计时；不能将能力期限替代对象期限。
            state
                .data_access
                .database()
                .in_context(async |conn| {
                    sqlx::query("SELECT api.recordings_v2_enqueue($1, $2, $3, $4, $5, $6)")
                        .bind(Uuid::new_v4())
                        .bind(&recording)
                        .bind(now_epoch_millis())
                        .bind(days("recording_raw")?)
                        .bind(days("recording_preview")?)
                        .bind(source.retention_expires_at_ms.unwrap_or(i64::MAX))
                        .execute(conn)
                        .await
                        .map_err(AppError::from)
                })
                .await?;
            Ok::<(), AppError>(())
        }
        .await;
        if result.is_err() {
            tracing::warn!(reason_code="recording_enqueue_failed",recording_id=%recording,
                operation_id=%operation,"单条录像登记失败，保留给下一轮重试");
        }
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct LeaseContext {
    kind: String,
    generation_id: Uuid,
    protocol: String,
    session_id: String,
    encoder: Option<String>,
    source_started_at_ms: i64,
    storage_operation_id: Uuid,
    wrapped_dek: String,
    source_expires_at_ms: i64,
    preview_expires_at_ms: i64,
    next_raw_chunk: i64,
    processed_next_frame: i64,
    target_ms: i64,
    generated_ms: i64,
    source_finished: bool,
}

async fn lease_context(state: &AppState, job: Uuid, lease: Uuid) -> Result<LeaseContext, AppError> {
    state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, LeaseContext>(
        "SELECT job.kind, generation.generation_id, generation.encoder, recording.protocol, recording.session_id, COALESCE(recording.started_at, recording.created_at) AS source_started_at_ms, recording.storage_operation_id, recording.wrapped_dek, generation.source_expires_at_ms, generation.preview_expires_at_ms, generation.next_raw_chunk, generation.processed_next_frame, generation.target_ms, generation.generated_ms, generation.source_finished FROM recording_jobs AS job JOIN recording_generations AS generation USING (generation_id) JOIN remote_recordings AS recording USING (recording_id) WHERE job.job_id = $1 AND job.lease_token = $2 AND job.state = 'RUNNING' AND job.lease_expires_at_ms > $3 AND (generation.source_expires_at_ms > $3 OR (job.kind = 'EXPORT' AND generation.preview_expires_at_ms > $3)) AND generation.tombstoned_at_ms IS NULL",
    ).bind(job).bind(lease).bind(now_epoch_millis()).fetch_optional(conn).await.map_err(AppError::from)
    }).await?.ok_or(AppError::Unauthorized)
}

pub(super) fn unwrap_dek(state: &AppState, wrapped: &str) -> Result<[u8; 32], AppError> {
    let encoded = state
        .credential_cipher
        .decrypt(wrapped)
        .map_err(AppError::from)?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(AppError::internal_from)?
        .try_into()
        .map_err(|bytes: Vec<u8>| {
            AppError::internal_from(format!("unexpected DEK length {}", bytes.len()))
        })
}

/// 仅 Unix 管理 socket 使用；服务身份、HMAC、有效期和 nonce 已在入口验证。
#[cfg_attr(not(unix), allow(dead_code))]
async fn dispatch(state: &AppState, request: ControlRequest) -> Result<Value, AppError> {
    use crate::security::audit_context::{AuditContext, scope};
    let worker = |realm| AuditContext {
        actor_id: "recordings-manager".to_owned(),
        tenant_id: Some(realm),
        request_id: None,
        platform_scope: false,
    };
    let db = state.data_access.database();
    let (job, lease, session) = match &request {
        ControlRequest::Version { .. } => return Err(AppError::Unauthorized),
        ControlRequest::Claim { .. } | ControlRequest::Heartbeat => {
            let heartbeat = matches!(&request, ControlRequest::Heartbeat);
            // 各租户单独登记、维护和领取；随机轮转避免队首租户长期独占执行器。
            let realms = sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM data.tenants WHERE enabled OR $1 ORDER BY random()",
            )
            .bind(heartbeat)
            .fetch_all(db.pool())
            .await?;
            for realm in realms {
                let action = match &request {
                    ControlRequest::Claim { kind } => ControlRequest::Claim { kind: kind.clone() },
                    _ => ControlRequest::Heartbeat,
                };
                let result = scope(worker(realm), dispatch_in_realm(state, action)).await?;
                if !result.is_null() {
                    return Ok(result);
                }
            }
            if heartbeat {
                state
                    .recordings_heartbeat_ms
                    .store(now_epoch_millis(), std::sync::atomic::Ordering::Release);
            }
            return Ok(Value::Null);
        }
        ControlRequest::TapProgress { session, .. } => (None, None, Some(format!("rs-{session}"))),
        ControlRequest::SourceChunk { job, lease, .. }
        | ControlRequest::ParserState { job, lease, .. }
        | ControlRequest::ParserProgress { job, lease, .. }
        | ControlRequest::ConsumerProgress { job, lease, .. }
        | ControlRequest::AuditIndex { job, lease, .. }
        | ControlRequest::EncoderFailed { job, lease, .. }
        | ControlRequest::Release { job, lease, .. }
        | ControlRequest::SourceGrant { job, lease, .. }
        | ControlRequest::DerivedGrant { job, lease, .. }
        | ControlRequest::MediaProgress { job, lease, .. }
        | ControlRequest::Objects { job, lease, .. }
        | ControlRequest::Renew { job, lease, .. }
        | ControlRequest::Progress { job, lease, .. }
        | ControlRequest::SelectEncoder { job, lease, .. }
        | ControlRequest::Allocate { job, lease, .. }
        | ControlRequest::Commit { job, lease, .. }
        | ControlRequest::Finish { job, lease, .. } => (Some(*job), Some(*lease), None),
    };
    // 归属从可信持久记录取得，协议不接受 worker 自报租户。
    let realm =
        sqlx::query_scalar::<_, Option<Uuid>>("SELECT api.recording_worker_realm($1,$2,$3)")
            .bind(job)
            .bind(lease)
            .bind(session)
            .fetch_one(db.pool())
            .await?
            .ok_or(AppError::Unauthorized)?;
    scope(worker(realm), dispatch_in_realm(state, request)).await
}

async fn dispatch_in_realm(state: &AppState, request: ControlRequest) -> Result<Value, AppError> {
    let now = now_epoch_millis();
    match request {
        ControlRequest::Version { .. } => Err(AppError::Unauthorized),
        ControlRequest::ParserProgress {
            job,
            lease,
            complete,
        } => {
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar("SELECT api.recordings_v2_parser_progress($1,$2,$3,$4)")
                            .bind(job)
                            .bind(lease)
                            .bind(complete)
                            .bind(now)
                            .fetch_one(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?,
            )?;
            Ok(Value::Null)
        }
        ControlRequest::ParserState { job, lease } => {
            let context = lease_context(state, job, lease).await?;
            require(context.kind == "PARSE")?;
            let checkpoint = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (Uuid,String)>(
                "SELECT storage_operation_id,wrapped_dek FROM recording_media_objects WHERE generation_id=$1 AND kind='PARSER_CHECKPOINT' AND state='COMMITTED' AND expires_at_ms>$2 ORDER BY sequence DESC LIMIT 1"
            ).bind(context.generation_id).bind(now).fetch_optional(conn).await.map_err(AppError::from)
    }).await?;
            let Some((operation, wrapped)) = checkpoint else {
                return Ok(Value::Null);
            };
            let grant =
                StorageExecutorService::grant_worker_read(operation, &unwrap_dek(state, &wrapped)?)
                    .await?;
            Ok(json!({"capability":grant.capability,"chunks":grant.chunk_count}))
        }
        ControlRequest::ConsumerProgress {
            job,
            lease,
            chunk,
            frame,
        } => {
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar(
                            "SELECT api.recordings_v2_consumer_progress($1,$2,$3,$4,$5)",
                        )
                        .bind(job)
                        .bind(lease)
                        .bind(as_i64(chunk)?)
                        .bind(as_i64(frame)?)
                        .bind(now)
                        .fetch_one(conn)
                        .await
                        .map_err(AppError::from)
                    })
                    .await?,
            )?;
            Ok(Value::Null)
        }
        ControlRequest::SourceChunk { job, lease, chunk } => {
            let context = lease_context(state, job, lease).await?;
            require(matches!(context.kind.as_str(), "PARSE" | "PREVIEW"))?;
            let info =
                StorageExecutorService::raw_chunk_digest(context.storage_operation_id, chunk)
                    .await?;
            Ok(json!({"sha256":info.sha256}))
        }
        ControlRequest::TapProgress {
            session,
            epoch,
            next_chunk,
            next_frame,
            connected,
        } => {
            let committed_chunk = tap_committed_chunk(session, epoch, next_chunk, next_frame)?;
            let session = format!("rs-{session}");
            let operation = state.data_access.database().in_context(async |conn| {
        sqlx::query_scalar::<_, Uuid>(
                "SELECT storage_operation_id FROM remote_recordings WHERE session_id=$1 AND state IN ('RECORDING','PENDING_REPLICATION','COMPLETED') AND NOT EXISTS(SELECT 1 FROM recording_tombstones WHERE recording_id=remote_recordings.recording_id)"
            ).bind(&session).fetch_optional(conn).await.map_err(AppError::from)
    }).await?.ok_or_else(|| {
                tracing::warn!(reason_code = "TAP_RECORDING_NOT_ACTIVE", session_id = %session,
                    "Tap 来源不存在、已终结或已删除");
                AppError::Unauthorized
            })?;
            // 首次 TapProgress 是连接屏障 (0,0)，尚无 raw chunk 可查询；只验证
            // epoch 与状态，后续非零水位仍必须逐块匹配 StorageExecutor 的持久回执。
            if let Some(chunk) = committed_chunk {
                let persisted =
                    StorageExecutorService::raw_chunk_watermark(operation, chunk).await?;
                if persisted != next_frame {
                    tracing::warn!(reason_code = "TAP_WATERMARK_MISMATCH", session_id = %session,
                        "Tap 水位与持久来源不一致");
                    return Err(AppError::Unauthorized);
                }
            }
            let accepted: bool = state
                .data_access
                .database()
                .in_context(async |conn| {
                    sqlx::query_scalar("SELECT api.recordings_v2_tap_cursor($1,$2,$3,$4,$5,$6)")
                        .bind(&session)
                        .bind(epoch)
                        .bind(as_i64(next_chunk)?)
                        .bind(as_i64(next_frame)?)
                        .bind(connected)
                        .bind(now)
                        .fetch_one(conn)
                        .await
                        .map_err(AppError::from)
                })
                .await?;
            if !accepted {
                tracing::warn!(reason_code = "TAP_CURSOR_REJECTED", session_id = %session,
                    "Tap 来源代次不一致或游标倒退");
                return Err(AppError::Unauthorized);
            }
            Ok(Value::Null)
        }
        ControlRequest::AuditIndex {
            job,
            lease,
            object,
            entries,
        } => {
            require(!entries.is_empty() && entries.len() <= 32)?;
            let clipboard = entries
                .iter()
                .all(|entry| entry.kind == crate::recordings_engine::audit::EventKind::Clipboard);
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar(
                            "SELECT api.recordings_v2_audit_index($1,$2,$3,$4,$5,$6)",
                        )
                        .bind(job)
                        .bind(lease)
                        .bind(object)
                        .bind(serde_json::to_value(entries).map_err(AppError::internal_from)?)
                        .bind(if clipboard {
                            state
                                .config
                                .recordings_manager
                                .policy
                                .clipboard_metadata_days as i32
                        } else {
                            state.config.recordings_manager.policy.audit_metadata_days as i32
                        })
                        .bind(now)
                        .fetch_one(conn)
                        .await
                        .map_err(AppError::from)
                    })
                    .await?,
            )?;
            Ok(Value::Null)
        }
        ControlRequest::EncoderFailed { job, lease } => {
            require(
                state.config.recordings_manager.policy.encoder_policy
                    == crate::recordings_engine::policy::EncoderPolicy::Auto,
            )?;
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar("SELECT api.recordings_v2_encoder_failed($1,$2,$3,$4)")
                            .bind(job)
                            .bind(lease)
                            .bind(Uuid::new_v4())
                            .bind(now)
                            .fetch_one(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?,
            )?;
            Ok(Value::Null)
        }
        ControlRequest::Heartbeat => {
            let db = state.data_access.database();
            let holds = db.in_context(async |conn| {
                sqlx::query_scalar::<_, Uuid>("SELECT request_id FROM recording_retention_holds WHERE applied_at_ms IS NULL AND cancelled_at_ms IS NULL ORDER BY requested_at_ms,request_id LIMIT 8")
                    .fetch_all(conn).await.map_err(AppError::from)
            }).await?;
            for request in holds {
                let mut tx = db.begin().await?;
                let prepared_at = crate::time::now_epoch_millis();
                let prepared = sqlx::query_as::<_, (Uuid, i64)>(
                    "SELECT operation_id,until_ms FROM api.prepare_recording_hold($1,$2)",
                )
                .bind(request)
                .bind(prepared_at)
                .fetch_optional(&mut *tx)
                .await?;
                if let Some((operation, until)) = prepared {
                    if StorageExecutorService::hold_recording(operation, until)
                        .await
                        .is_err()
                    {
                        tracing::warn!(reason_code="recording_hold_pending",request_id=%request,"录像限期保留仍待应用");
                        continue;
                    }
                    // 结算与下发使用同一事务；通信失败可按同一操作号和期限幂等重试。
                    require(
                        sqlx::query_scalar("SELECT api.recordings_v2_apply_hold($1,$2)")
                            .bind(request)
                            .bind(prepared_at)
                            .fetch_one(&mut *tx)
                            .await?,
                    )?;
                }
                tx.commit().await?;
            }
            let warned = state
                .data_access
                .database()
                .in_context(async |conn| {
                    sqlx::query_scalar::<_, i64>("SELECT api.recordings_v2_housekeeping($1)")
                        .bind(now)
                        .fetch_one(conn)
                        .await
                        .map_err(AppError::from)
                })
                .await?;
            if warned > 0 {
                tracing::warn!(
                    reason_code = "recording_source_expiring",
                    pending_jobs = warned,
                    "录像来源将于 24 小时内到期，已提升补读任务优先级"
                );
            }
            let deletions = state.data_access.database().in_context(async |conn| {
        sqlx::query_scalar::<_, Uuid>(
                "SELECT operation_id FROM recording_deletions WHERE completed_at_ms IS NULL ORDER BY created_at_ms LIMIT 8"
            ).fetch_all(conn).await.map_err(AppError::from)
    }).await?;
            for operation in deletions {
                if StorageExecutorService::delete_recording_object(operation)
                    .await
                    .is_err()
                {
                    tracing::warn!(
                        reason_code = "recording_object_delete_pending",
                        "录像对象删除仍待重试"
                    );
                    break;
                }
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query("SELECT api.recordings_v2_deleted($1,$2)")
                            .bind(operation)
                            .bind(now)
                            .execute(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?;
            }
            Ok(Value::Null)
        }
        ControlRequest::Release { job, lease } => {
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar("SELECT api.recordings_v2_release($1,$2,$3)")
                            .bind(job)
                            .bind(lease)
                            .bind(now)
                            .fetch_one(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?,
            )?;
            Ok(Value::Null)
        }
        ControlRequest::Objects {
            job,
            lease,
            kind,
            sequence,
        } => {
            let context = lease_context(state, job, lease).await?;
            require(
                object_kind_allowed(&context.kind, &kind)
                    || (context.kind == "EXPORT" && matches!(kind.as_str(), "INIT" | "SEGMENT")),
            )?;
            let rows = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (Uuid, String, i64, i64)>(
                "SELECT object_id, kind, sequence, end_frame_exclusive FROM recording_media_objects WHERE generation_id = $1 AND kind = $2 AND sequence >= $3 AND state = 'COMMITTED' AND expires_at_ms > $4 ORDER BY sequence LIMIT 128",
            ).bind(context.generation_id).bind(kind).bind(as_i64(sequence)?).bind(now).fetch_all(conn).await.map_err(AppError::from)
    }).await?;
            Ok(Value::Array(rows.into_iter().map(|(id, kind, sequence, end_frame)|
                json!({"id":id,"kind":kind,"sequence":sequence,"endFrame":end_frame})).collect()))
        }
        ControlRequest::MediaProgress {
            job,
            lease,
            complete,
        } => {
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar("SELECT api.recordings_v2_media_progress($1,$2,$3,$4)")
                            .bind(job)
                            .bind(lease)
                            .bind(complete)
                            .bind(now)
                            .fetch_one(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?,
            )?;
            Ok(Value::Null)
        }
        ControlRequest::DerivedGrant { job, lease, object } => {
            let context = lease_context(state, job, lease).await?;
            require(matches!(context.kind.as_str(), "EXPORT" | "PREVIEW"))?;
            let (operation, wrapped) = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (Uuid, String)>(
                "SELECT storage_operation_id, wrapped_dek FROM recording_media_objects WHERE generation_id = $1 AND object_id = $2 AND kind IN ('INIT','SEGMENT') AND ($4='EXPORT' OR kind='INIT') AND state = 'COMMITTED' AND expires_at_ms > $3",
            ).bind(context.generation_id).bind(object).bind(now).bind(&context.kind).fetch_optional(conn).await.map_err(AppError::from)
    }).await?.ok_or(AppError::Unauthorized)?;
            let grant =
                StorageExecutorService::grant_worker_read(operation, &unwrap_dek(state, &wrapped)?)
                    .await?;
            Ok(json!({"capability":grant.capability,"chunks":grant.chunk_count}))
        }
        ControlRequest::SourceGrant { job, lease } => {
            let context = lease_context(state, job, lease).await?;
            require(matches!(context.kind.as_str(), "PARSE" | "PREVIEW"))?;
            let dek = unwrap_dek(state, &context.wrapped_dek)?;
            let grant =
                StorageExecutorService::grant_committed_read(context.storage_operation_id, &dek)
                    .await?;
            Ok(json!({"capability":grant.capability}))
        }
        ControlRequest::Claim { kind } => {
            if !matches!(kind.as_str(), "PARSE" | "PREVIEW" | "EXPORT") {
                return Err(AppError::Unauthorized);
            }
            // 补登暂时不可用时，已入队的其他会话仍可领取。
            if enqueue_finished(state).await.is_err() {
                tracing::warn!(
                    reason_code = "recording_enqueue_scan_failed",
                    kind,
                    "录像补登扫描失败；继续领取已有任务"
                );
            }
            let lease = Uuid::new_v4();
            let job = state
                .data_access
                .database()
                .in_context(async |conn| {
                    sqlx::query_scalar::<_, Uuid>(
                        "SELECT job_id FROM api.recordings_v2_claim($1, $2, $3)",
                    )
                    .bind(now)
                    .bind(lease)
                    .bind(kind)
                    .fetch_optional(conn)
                    .await
                    .map_err(AppError::from)
                })
                .await?;
            let Some(job) = job else {
                return Ok(Value::Null);
            };
            let mut stage = "lease_context";
            let prepared = async {
                let context = lease_context(state, job, lease).await?;
                stage = "unwrap_key";
                let grant = if context.kind == "EXPORT" {
                    crate::service::storage_executor::RecordingReadGrant {
                        accepted_bytes: None,
                        capability: String::new(),
                        chunk_count: 0,
                    }
                } else {
                    let dek = unwrap_dek(state, &context.wrapped_dek)?;
                    stage = "raw_read_grant";
                    StorageExecutorService::grant_committed_read(context.storage_operation_id, &dek)
                        .await?
                };
                stage = "session_id";
                let session = context
                    .session_id
                    .strip_prefix("rs-")
                    .and_then(|value| Uuid::parse_str(value).ok())
                    .ok_or(AppError::Internal)?;
                Ok::<Value, AppError>(json!({
                    "job": job,
                    "kind": context.kind,
                    "lease": lease,
                    "generation": context.generation_id,
                    "protocol": context.protocol,
                    "session": session,
                    "encoder": context.encoder,
                    "rawCapability": grant.capability,
                    "chunkCount": grant.chunk_count,
                    "sourceStartedAtMs": context.source_started_at_ms,
                    "sourceExpiresAtMs": context.source_expires_at_ms,
                    "nextRawChunk": context.next_raw_chunk,
                    "nextFrame": context.processed_next_frame,
                    "targetMs": context.target_ms,
                    "generatedMs": context.generated_ms,
                    "sourceFinished": context.source_finished
                }))
            }
            .await;
            match prepared {
                Ok(value) => Ok(value),
                Err(error) => {
                    // 复用有界退避和最终失败状态，避免坏来源反复抢占其他会话的任务。
                    let recorded = state
                        .data_access
                        .database()
                        .in_context(async |conn| {
                            sqlx::query_scalar::<_, bool>(
                        "SELECT api.recordings_v2_finish_job($1,$2,'CLAIM_PREPARE_FAILED',$3)",
                    )
                    .bind(job)
                    .bind(lease)
                    .bind(now_epoch_millis()).fetch_one(conn).await.map_err(AppError::from)
                        })
                        .await
                        .unwrap_or(false);
                    tracing::warn!(reason_code = "recording_claim_prepare_failed", stage,
                        retry_recorded = recorded, job_id = %job, "录像任务上下文准备失败");
                    Err(error)
                }
            }
        }
        ControlRequest::Renew { job, lease } => {
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar("SELECT api.recordings_v2_renew($1, $2, $3)")
                            .bind(job)
                            .bind(lease)
                            .bind(now)
                            .fetch_one(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?,
            )?;
            Ok(Value::Null)
        }
        ControlRequest::Progress {
            job,
            lease,
            chunk,
            frame,
        } => {
            if chunk == 0 {
                return Err(AppError::Unauthorized);
            }
            let context = lease_context(state, job, lease).await?;
            if StorageExecutorService::raw_chunk_watermark(context.storage_operation_id, chunk - 1)
                .await?
                != frame
            {
                return Err(AppError::Unauthorized);
            }
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar("SELECT api.recordings_v2_progress($1, $2, $3, $4, $5)")
                            .bind(job)
                            .bind(lease)
                            .bind(as_i64(chunk)?)
                            .bind(as_i64(frame)?)
                            .bind(now)
                            .fetch_one(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?,
            )?;
            Ok(Value::Null)
        }
        ControlRequest::SelectEncoder {
            job,
            lease,
            encoder,
        } => {
            if !matches!(encoder.as_str(), "nvenc" | "qsv" | "vaapi" | "openh264") {
                return Err(AppError::Unauthorized);
            }
            let context = lease_context(state, job, lease).await?;
            let changed = state
                .data_access
                .database()
                .in_context(async |conn| {
                    sqlx::query_scalar::<_, bool>(
                        "SELECT api.recordings_v2_encoder($1, $2, $3, $4)",
                    )
                    .bind(context.generation_id)
                    .bind(job)
                    .bind(lease)
                    .bind(encoder)
                    .fetch_one(conn)
                    .await
                    .map_err(AppError::from)
                })
                .await?;
            require(changed)?;
            Ok(Value::Null)
        }
        ControlRequest::Allocate {
            job,
            lease,
            kind,
            sequence,
            first_frame,
            end_frame_exclusive,
            start_ms,
            duration_ms,
        } => {
            let context = lease_context(state, job, lease).await?;
            require(object_kind_allowed(&context.kind, &kind))?;
            let namespace = match kind.as_str() {
                "INIT" | "SEGMENT" => "recording_preview",
                "EXPORT" => "recording_export",
                "AUDIT_COMMAND" => "audit_command",
                "AUDIT_CLIPBOARD" => "audit_clipboard",
                "AUDIT_FILE" => "audit_file_metadata",
                "CHECKPOINT" | "PARSER_CHECKPOINT" => "recording_checkpoint",
                _ => return Err(AppError::Unauthorized),
            };
            if end_frame_exclusive <= first_frame {
                return Err(AppError::Unauthorized);
            }
            let operation = Uuid::new_v4();
            let object = Uuid::new_v4();
            let mut dek = [0; 32];
            OsRng.fill_bytes(&mut dek);
            let wrapped = state
                .credential_cipher
                .encrypt(&base64::engine::general_purpose::STANDARD.encode(dek))
                .map_err(AppError::from)?;
            let configured_days = StorageExecutorService::configuration()
                .await?
                .policies
                .into_iter()
                .find(|policy| {
                    policy.namespace == namespace && policy.name == format!("{namespace}-default")
                })
                .ok_or(AppError::Internal)?
                .retention_days;
            let policy_expiry = |anchor: i64| -> Result<i64, AppError> {
                match configured_days {
                    Some(days) => anchor
                        .checked_add(i64::from(days) * 86400000)
                        .ok_or(AppError::Internal),
                    None => Ok(i64::MAX),
                }
            };
            let expiry = if kind.starts_with("AUDIT_") {
                context
                    .source_started_at_ms
                    .checked_add(as_i64(start_ms)?)
                    .ok_or(AppError::Internal)?
            } else if matches!(kind.as_str(), "CHECKPOINT" | "PARSER_CHECKPOINT") {
                // 活跃来源的结束时间尚未确定，解析快照按开始时间计算较短期限，绝不晚于 raw。
                context
                    .source_expires_at_ms
                    .min(policy_expiry(context.source_started_at_ms)?)
            } else if kind == "EXPORT" {
                // 未发布暂存最多额外保留一个任务时限，提交时收紧到存储封存时间起算。
                policy_expiry(now.saturating_add(86400000))?
            } else {
                context.preview_expires_at_ms
            };
            let expiry = if kind.starts_with("AUDIT_") {
                policy_expiry(expiry)?
            } else {
                expiry
            };
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar(
                    "SELECT api.recordings_v2_object($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
                )
                .bind(job)
                .bind(lease)
                .bind(object)
                .bind(operation)
                .bind(wrapped)
                .bind(kind)
                .bind(as_i64(sequence)?)
                .bind(as_i64(first_frame)?)
                .bind(as_i64(end_frame_exclusive)?)
                .bind(as_i64(start_ms)?)
                .bind(as_i64(duration_ms)?)
                .bind(expiry)
                .bind(now).fetch_one(conn).await.map_err(AppError::from)
                    })
                    .await?,
            )?;
            let capability =
                StorageExecutorService::start_derived(operation, namespace, &dek).await?;
            StorageExecutorService::set_recording_expiry(operation, expiry).await?;
            Ok(json!({"object": object, "capability": capability}))
        }
        ControlRequest::Commit { job, lease, object } => {
            let context = lease_context(state, job, lease).await?;
            let (operation, mut expiry, kind, wrapped) = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (Uuid, i64, String, String)>("SELECT storage_operation_id, expires_at_ms, kind, wrapped_dek FROM recording_media_objects WHERE object_id = $1 AND generation_id = $2 AND state = 'WRITING'")
                .bind(object).bind(context.generation_id).fetch_optional(conn).await.map_err(AppError::from)
    }).await?.ok_or(AppError::Unauthorized)?;
            StorageExecutorService::inspect_sealed(operation).await?;
            if kind == "INIT" {
                let bytes =
                    StorageExecutorService::read_derived(operation, &unwrap_dek(state, &wrapped)?)
                        .await?;
                let codec = crate::recordings_engine::media::initialization_codec(&bytes)
                    .map_err(AppError::internal_from)?;
                require(
                    state
                        .data_access
                        .database()
                        .in_context(async |conn| {
                            sqlx::query_scalar("SELECT api.recordings_v2_codec($1,$2,$3,$4)")
                                .bind(job)
                                .bind(lease)
                                .bind(codec)
                                .bind(now)
                                .fetch_one(conn)
                                .await
                                .map_err(AppError::from)
                        })
                        .await?,
                )?;
            }
            if kind == "EXPORT" {
                let sealed = StorageExecutorService::sealed_recording_info(operation).await?;
                let days = StorageExecutorService::configuration()
                    .await?
                    .policies
                    .into_iter()
                    .find(|policy| policy.name == "recording_export-default")
                    .ok_or(AppError::Internal)?
                    .retention_days;
                expiry = match days {
                    Some(days) => sealed
                        .finished_at_ms
                        .checked_add(i64::from(days) * 86400000)
                        .ok_or(AppError::Internal)?,
                    None => i64::MAX,
                };
                require(
                    state
                        .data_access
                        .database()
                        .in_context(async |conn| {
                            sqlx::query_scalar(
                                "SELECT api.recordings_v2_export_expiry($1,$2,$3,$4,$5)",
                            )
                            .bind(job)
                            .bind(lease)
                            .bind(object)
                            .bind(expiry)
                            .bind(now)
                            .fetch_one(conn)
                            .await
                            .map_err(AppError::from)
                        })
                        .await?,
                )?;
            }
            StorageExecutorService::set_recording_expiry(operation, expiry).await?;
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar("SELECT api.recordings_v2_commit($1,$2,$3,$4)")
                            .bind(job)
                            .bind(lease)
                            .bind(object)
                            .bind(now)
                            .fetch_one(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?,
            )?;
            Ok(Value::Null)
        }
        ControlRequest::Finish {
            job,
            lease,
            error_code,
        } => {
            require(
                state
                    .data_access
                    .database()
                    .in_context(async |conn| {
                        sqlx::query_scalar("SELECT api.recordings_v2_finish_job($1,$2,$3,$4)")
                            .bind(job)
                            .bind(lease)
                            .bind(error_code)
                            .bind(now)
                            .fetch_one(conn)
                            .await
                            .map_err(AppError::from)
                    })
                    .await?,
            )?;
            Ok(Value::Null)
        }
    }
}

fn require(value: bool) -> Result<(), AppError> {
    if value {
        Ok(())
    } else {
        Err(AppError::Conflict("录像任务状态已变化".into()))
    }
}

fn object_kind_allowed(job_kind: &str, object_kind: &str) -> bool {
    matches!(
        (job_kind, object_kind),
        (
            "PARSE",
            "AUDIT_COMMAND" | "AUDIT_CLIPBOARD" | "AUDIT_FILE" | "PARSER_CHECKPOINT"
        ) | ("PREVIEW", "INIT" | "SEGMENT" | "CHECKPOINT")
            | ("EXPORT", "EXPORT")
    )
}

/// 零水位没有可查询的已提交块；混合零值、无效来源和溢出在访问执行面前拒绝。
fn tap_committed_chunk(
    session: Uuid,
    epoch: Uuid,
    chunk: u64,
    frame: u64,
) -> Result<Option<u64>, AppError> {
    require(!session.is_nil() && !epoch.is_nil() && ((chunk == 0) == (frame == 0)))?;
    as_i64(chunk)?;
    as_i64(frame)?;
    Ok(chunk.checked_sub(1))
}

fn as_i64(value: u64) -> Result<i64, AppError> {
    i64::try_from(value).map_err(|_| AppError::BadRequest("录像计数超限".into()))
}

/// 只列出已封存对象，不暴露存储路径、DEK 或内部 capability。
pub async fn manifest(
    state: &AppState,
    recording: &str,
    position: u64,
    next_sequence: Option<u64>,
) -> Result<Value, AppError> {
    if position > 86400000 {
        return Err(AppError::BadRequest("播放位置超限".into()));
    }
    state
        .data_access
        .database()
        .in_context(async |conn| {
            sqlx::query("SELECT api.recordings_v2_watch($1,$2,$3,$4,$5)")
                .bind(recording)
                .bind(now_epoch_millis())
                .bind(as_i64(position)?)
                .bind(i64::from(state.config.recordings_manager.policy.low_water_seconds) * 1000)
                .bind(i64::from(state.config.recordings_manager.policy.high_water_seconds) * 1000)
                .execute(conn)
                .await
                .map_err(AppError::from)
        })
        .await?;
    let generation = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (Uuid, String, bool, i64, i64, Option<String>, bool)>(
        "SELECT generation_id, state, video_finished, generated_ms, preview_expires_at_ms, video_codec, source_expires_at_ms<=$2 FROM recording_generations WHERE recording_id = $1 AND tombstoned_at_ms IS NULL AND preview_expires_at_ms > $2 ORDER BY (generated_ms > 0) DESC, created_at_ms DESC LIMIT 1",
    ).bind(recording).bind(now_epoch_millis()).fetch_optional(conn).await.map_err(AppError::from)
    }).await?;
    let Some(values) = generation else {
        return Ok(
            json!({"status":"PREPARING", "segments":[], "finished":false,"sourceExpired":false}),
        );
    };
    let (generation, status, finished, generated, expiry, codec, source_expired) = values;
    let next_sequence = match next_sequence {
        Some(sequence) => as_i64(sequence)?,
        None => state.data_access.database().in_context(async |conn| {
        sqlx::query_scalar::<_, i64>(
            "SELECT COALESCE((SELECT sequence FROM recording_media_objects WHERE generation_id=$1 AND kind='SEGMENT' AND state='COMMITTED' AND expires_at_ms>$2 AND start_ms<=$3 ORDER BY start_ms DESC LIMIT 1),0)"
        ).bind(generation).bind(now_epoch_millis()).bind(as_i64(position)?).fetch_one(conn).await.map_err(AppError::from)
    }).await?,
    };
    let objects = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (Uuid, String, i64, i64, i64)>(
        "SELECT object_id, kind, sequence, start_ms, duration_ms FROM recording_media_objects WHERE generation_id = $1 AND (kind = 'INIT' OR (kind = 'SEGMENT' AND sequence >= $3)) AND state = 'COMMITTED' AND expires_at_ms > $2 ORDER BY sequence, kind LIMIT 129",
    ).bind(generation).bind(now_epoch_millis()).bind(next_sequence).fetch_all(conn).await.map_err(AppError::from)
    }).await?;
    let segment_count = state.data_access.database().in_context(async |conn| {
        sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM recording_media_objects WHERE generation_id = $1 AND kind = 'SEGMENT' AND state = 'COMMITTED' AND expires_at_ms > $2",
    ).bind(generation).bind(now_epoch_millis()).fetch_one(conn).await.map_err(AppError::from)
    }).await?;
    let init = objects
        .iter()
        .find(|object| object.1 == "INIT")
        .map(|object| object.0);
    let mime = codec.map(|codec| format!("video/mp4; codecs=\"{codec}\""));
    let segments: Vec<Value> = objects.into_iter().filter(|object| object.1 == "SEGMENT")
        .map(|(id, _, sequence, start, duration)| json!({"id":id,"sequence":sequence,"startMs":start,"durationMs":duration})).collect();
    Ok(
        json!({"generation":generation,"status":status,"initialization":init,"segments":segments,
        "finished":finished,"segmentCount":segment_count,"generatedMs":generated,"expiresAtMs":expiry,"mimeType":mime,"nextSequence":next_sequence,"sourceExpired":source_expired}),
    )
}

/// 单段读取有界；授权在 HTTP 层逐次校验，来源过期不影响仍在保留期内的已派生片段。
pub async fn media_object(
    state: &AppState,
    recording: &str,
    object: Uuid,
) -> Result<Vec<u8>, AppError> {
    let (operation, wrapped) = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (Uuid, String)>(
        "SELECT object.storage_operation_id, object.wrapped_dek FROM recording_media_objects AS object JOIN recording_generations AS generation USING (generation_id) WHERE generation.recording_id = $1 AND object.object_id = $2 AND object.kind IN ('INIT','SEGMENT') AND object.state = 'COMMITTED' AND object.expires_at_ms > $3 AND generation.tombstoned_at_ms IS NULL",
    ).bind(recording).bind(object).bind(now_epoch_millis()).fetch_optional(conn).await.map_err(AppError::from)
    }).await?
        .ok_or_else(|| AppError::NotFound("视频片段不可用".into()))?;
    StorageExecutorService::read_derived(operation, &unwrap_dek(state, &wrapped)?).await
}

pub async fn request_export(
    state: &AppState,
    recording: &str,
    owner: &str,
) -> Result<Value, AppError> {
    require(
        state
            .data_access
            .database()
            .in_context(async |conn| {
                sqlx::query_scalar("SELECT api.recordings_v2_export($1,$2,$3)")
                    .bind(recording)
                    .bind(owner)
                    .bind(now_epoch_millis())
                    .fetch_one(conn)
                    .await
                    .map_err(AppError::from)
            })
            .await?,
    )?;
    let object = state.data_access.database().in_context(async |conn| {
        sqlx::query_scalar::<_, Uuid>(
        "SELECT object_id FROM recording_media_objects AS object JOIN recording_generations AS generation USING(generation_id) WHERE generation.recording_id = $1 AND object.kind = 'EXPORT' AND object.state = 'COMMITTED' AND object.expires_at_ms > $2 AND generation.tombstoned_at_ms IS NULL AND generation.superseded_by IS NULL",
    ).bind(recording).bind(now_epoch_millis()).fetch_optional(conn).await.map_err(AppError::from)
    }).await?;
    Ok(json!({"status": if object.is_some() { "READY" } else { "PREPARING" },"object":object}))
}

pub async fn export_grant(
    state: &AppState,
    recording: &str,
    object: Uuid,
) -> Result<crate::service::storage_executor::RecordingReadGrant, AppError> {
    let (operation, wrapped) = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (Uuid, String)>(
        "SELECT object.storage_operation_id, object.wrapped_dek FROM recording_media_objects AS object JOIN recording_generations AS generation USING(generation_id) WHERE generation.recording_id = $1 AND object.object_id = $2 AND object.kind = 'EXPORT' AND object.state = 'COMMITTED' AND object.expires_at_ms > $3 AND generation.tombstoned_at_ms IS NULL",
    ).bind(recording).bind(object).bind(now_epoch_millis()).fetch_optional(conn).await.map_err(AppError::from)
    }).await?.ok_or(AppError::Unauthorized)?;
    StorageExecutorService::grant_recording_read(operation, &unwrap_dek(state, &wrapped)?).await
}

#[cfg(test)]
mod tests {
    use super::{object_kind_allowed, tap_committed_chunk};
    use uuid::Uuid;

    #[tokio::test]
    async fn revoked_during_storage_read_discards_chunk() {
        use std::cell::Cell;

        let allowed = Cell::new(true);
        let check = || {
            std::future::ready(
                allowed
                    .get()
                    .then_some(())
                    .ok_or(crate::error::AppError::Unauthorized),
            )
        };
        let result = super::authorized_chunk(
            async {
                allowed.set(false);
                Ok(Some(42))
            },
            check,
        )
        .await;
        assert!(matches!(result, Err(crate::error::AppError::Unauthorized)));

        let read_started = Cell::new(false);
        let result = super::authorized_chunk(
            async {
                read_started.set(true);
                Ok(Some(42))
            },
            check,
        )
        .await;
        assert!(!read_started.get());
        assert!(matches!(result, Err(crate::error::AppError::Unauthorized)));
    }

    #[test]
    fn initial_tap_barrier_skips_storage_but_nonzero_barrier_selects_committed_chunk() {
        let session = Uuid::new_v4();
        let epoch = Uuid::new_v4();
        assert_eq!(tap_committed_chunk(session, epoch, 0, 0).unwrap(), None);
        assert_eq!(tap_committed_chunk(session, epoch, 1, 1).unwrap(), Some(0));
        for (source, generation, chunk, frame) in [
            (Uuid::nil(), epoch, 0, 0),
            (session, Uuid::nil(), 0, 0),
            (session, epoch, 0, 1),
            (session, epoch, 1, 0),
            (session, epoch, u64::MAX, 1),
        ] {
            assert!(tap_committed_chunk(source, generation, chunk, frame).is_err());
        }
    }

    #[test]
    fn object_kinds_do_not_cross_job_permissions() {
        assert!(object_kind_allowed("PARSE", "AUDIT_COMMAND"));
        assert!(object_kind_allowed("PREVIEW", "SEGMENT"));
        assert!(object_kind_allowed("EXPORT", "EXPORT"));
        for (job, object) in [
            ("PARSE", "SEGMENT"),
            ("EXPORT", "AUDIT_COMMAND"),
            ("PREVIEW", "EXPORT"),
            ("", "INIT"),
            ("PREVIEW", ""),
        ] {
            assert!(!object_kind_allowed(job, object));
        }
    }
}
