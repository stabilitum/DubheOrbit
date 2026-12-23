//! 内容审计入口：首次验证码，后续逐次静默签发并消费单用途令牌，不复用票据。

use crate::recordings_engine::audit::{FILE_LIMIT, FILE_PART_BASE};
use axum::body::Body;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::AppError;
use crate::infrastructure::redis::{CacheKey, RedisStore};
use crate::service::{audit::AuditService, auth::AuthService, iam::IamService};
use crate::state::AppState;
use crate::time::now_epoch_millis;

const VERIFIED_ENTRY_TTL_SECONDS: u64 = 900;
const AUDIT_PAGE_TEXT_BYTES: usize = 1024 * 1024;

// 整页都装不下的事件保留元数据，通过属性单独读取；仅剩余空间不足时才换页。
fn include_page_text(row: &mut Value, text: &str, remaining: &mut usize) -> bool {
    if text.len() > AUDIT_PAGE_TEXT_BYTES {
        return true;
    }
    if text.len() > *remaining {
        return false;
    }
    *remaining -= text.len();
    row["body"] = json!(text);
    true
}

#[cfg(test)]
mod page_tests {
    use super::*;

    #[test]
    fn oversized_first_row_preserves_cursor_and_utf8_byte_budget() {
        let mut row = json!({"ordinal": 0});
        let mut remaining = AUDIT_PAGE_TEXT_BYTES;
        assert!(include_page_text(
            &mut row,
            &"a".repeat(remaining + 1),
            &mut remaining
        ));
        assert_eq!(row, json!({"ordinal": 0}));
        assert_eq!(remaining, AUDIT_PAGE_TEXT_BYTES);
        remaining = 3;
        assert!(include_page_text(&mut row, "文", &mut remaining));
        assert_eq!(remaining, 0);
        assert_eq!(row["body"], "文");
        assert!(!include_page_text(&mut row, "a", &mut remaining));
    }
}

fn entry_key(
    store: &RedisStore,
    secret: &str,
    tenant: Uuid,
    session: &str,
    recording: &str,
) -> Result<CacheKey, AppError> {
    let digest = crate::security::crypto::hmac_token_hash(
        secret,
        "recording-audit-entry-v2",
        &format!("{tenant}:{session}:{recording}"),
    )?;
    store.key(&["recording-audit-entry", &digest])
}

/// 验证码成功后只保存服务端入场标记，不向浏览器签发可复用票据。
pub async fn mark_verified_entry(
    state: &AppState,
    tenant: Uuid,
    session: &str,
    recording: &str,
) -> Result<(), AppError> {
    let store = state.data_access.redis();
    store
        .set_json(
            &entry_key(
                store,
                &state.config.backend.session.op_token_secret,
                tenant,
                session,
                recording,
            )?,
            &true,
            std::num::NonZeroU64::new(VERIFIED_ENTRY_TTL_SECONDS).ok_or(AppError::Internal)?,
        )
        .await
}

/// 每次静默签发都要求同会话、同录像曾完成验证码；标记固定 15 分钟，不滑动续期。
pub async fn check_silent_entry(
    state: &AppState,
    tenant: Uuid,
    session: &str,
    recording: &str,
) -> Result<(), AppError> {
    let store = state.data_access.redis();
    require_verified_entry(
        store,
        &entry_key(
            store,
            &state.config.backend.session.op_token_secret,
            tenant,
            session,
            recording,
        )?,
    )
    .await
}

async fn require_verified_entry(store: &RedisStore, key: &CacheKey) -> Result<(), AppError> {
    if store.get_json::<bool>(key).await? != Some(true) {
        return Err(AppError::Forbidden(
            "内容审计授权已到期，请关闭弹窗后重新验证".into(),
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
pub(super) mod entry_tests {
    use super::*;
    use deadpool_redis::redis::cmd;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    pub(crate) struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    pub(crate) async fn isolated_redis() -> (Server, RedisStore) {
        // 从释放临时端口到 Redis 完成监听之间，其他测试可能选中同一个端口。
        static START: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _guard = START.lock().await;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("临时端口");
        let port = listener.local_addr().expect("端口").port();
        drop(listener);
        let mut server = Server(
            Command::new("redis-server")
                .args([
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    &port.to_string(),
                    "--save",
                    "",
                    "--appendonly",
                    "no",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("CI 需要 redis-server"),
        );
        let store = RedisStore::new(&crate::config::RedisSection {
            port,
            username: String::new(),
            password: String::new(),
            key_prefix: format!("audit-test:{}:", Uuid::new_v4()),
            ..crate::config::RedisSection::default()
        })
        .expect("独立 Redis");
        for attempt in 0..100 {
            assert!(server.0.try_wait().expect("检查 Redis 进程").is_none());
            if store.ping().await.is_ok() {
                break;
            }
            assert!(attempt < 99, "Redis 启动超时");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (server, store)
    }

    #[tokio::test]
    async fn concurrent_rebuild_has_one_holder_and_rejects_stale_publication() {
        let (_server, store) = isolated_redis().await;
        let key = store.key(&["test", "directory"]).unwrap();
        let mut claims = tokio::task::JoinSet::new();
        for _ in 0..100 {
            let store = store.clone();
            let key = key.clone();
            claims.spawn(async move {
                let owner = Uuid::new_v4();
                store
                    .claim_rebuild(&key, owner)
                    .await
                    .unwrap()
                    .then_some(owner)
            });
        }
        let mut winners = Vec::new();
        while let Some(result) = claims.join_next().await {
            winners.extend(result.unwrap());
        }
        assert_eq!(winners.len(), 1);
        let ttl = std::num::NonZeroU64::new(30).unwrap();
        let first = winners[0];
        assert!(store.publish_rebuild(&key, first, &1, ttl).await.unwrap());
        let next = Uuid::new_v4();
        assert!(store.claim_rebuild(&key, next).await.unwrap());
        assert!(!store.publish_rebuild(&key, first, &0, ttl).await.unwrap());
        assert!(store.publish_rebuild(&key, next, &2, ttl).await.unwrap());
        assert_eq!(store.get_json::<i32>(&key).await.unwrap(), Some(2));
    }

    #[tokio::test]
    async fn entry_gate_is_session_recording_bound_expires_and_fails_closed() {
        let (mut server, store) = isolated_redis().await;
        let secret = "test-only-audit-entry-secret-at-least-32-bytes";
        let tenant = Uuid::new_v4();
        let key = entry_key(&store, secret, tenant, "session-1", "rr-1").expect("key");
        let initial = require_verified_entry(&store, &key).await;
        assert!(
            matches!(initial, Err(AppError::Forbidden(_))),
            "{initial:?}"
        );
        store
            .set_json(
                &key,
                &true,
                std::num::NonZeroU64::new(VERIFIED_ENTRY_TTL_SECONDS).expect("TTL"),
            )
            .await
            .expect("标记验证成功");
        for _ in 0..2 {
            require_verified_entry(&store, &key)
                .await
                .expect("非消耗型服务端标记");
        }
        for (realm, session, recording) in [
            (tenant, "session-2", "rr-1"),
            (tenant, "session-1", "rr-2"),
            (Uuid::new_v4(), "session-1", "rr-1"),
        ] {
            assert!(
                require_verified_entry(
                    &store,
                    &entry_key(&store, secret, realm, session, recording).expect("key")
                )
                .await
                .is_err()
            );
        }
        let mut connection = store.acquire().await.expect("连接");
        let ttl: i64 = cmd("TTL")
            .arg(key.as_str())
            .query_async(&mut connection)
            .await
            .expect("TTL");
        assert!((1..=VERIFIED_ENTRY_TTL_SECONDS as i64).contains(&ttl));
        let _: i64 = cmd("PEXPIRE")
            .arg(key.as_str())
            .arg(1)
            .query_async(&mut connection)
            .await
            .expect("到期");
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(require_verified_entry(&store, &key).await.is_err());
        drop(connection);
        server.0.kill().expect("停止临时 Redis");
        server.0.wait().expect("回收临时 Redis");
        assert!(require_verified_entry(&store, &key).await.is_err());
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditBodyRequest {
    pub ordinal: u32,
    pub purpose: AuditPurpose,
    #[serde(default)]
    pub binary: bool,
    pub authorization_token: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditPurpose {
    View,
    Copy,
    Download,
}

impl AuditPurpose {
    fn name(self) -> &'static str {
        match self {
            Self::View => "view",
            Self::Copy => "copy",
            Self::Download => "download",
        }
    }
}

/// 返回固定大小元数据页；不读取正文，已过期正文保持可见的 bodyAvailable=false。
struct AuditCursor {
    object: Option<Uuid>,
    ordinal: u32,
}

async fn list(
    state: &AppState,
    recording: &str,
    owner: &str,
    cursor: AuditCursor,
) -> Result<Value, AppError> {
    if cursor.ordinal > 100000 {
        return Err(AppError::BadRequest("审计分页位置无效".into()));
    }
    let progress=state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_,(bool,String,bool)>(
        "SELECT generation.audit_finished,job.state,EXISTS(SELECT 1 FROM recording_audit_events AS event JOIN recording_media_objects AS object USING(object_id) WHERE object.generation_id=generation.generation_id AND event.completeness<>'complete') FROM recording_generations AS generation JOIN recording_jobs AS job USING(generation_id) JOIN data.actor_recordings AS recording USING(recording_id) WHERE generation.recording_id=$1 AND recording.user_id=$2 AND generation.tombstoned_at_ms IS NULL AND job.kind='PARSE' ORDER BY generation.created_at_ms,generation.generation_id LIMIT 1"
    ).bind(recording).bind(owner).fetch_optional(conn).await.map_err(AppError::from)
    }).await?;
    let coverage = if !state.config.recordings_manager.policy.enabled {
        "disabled"
    } else {
        match progress {
            Some((true, _, false)) => "complete",
            Some((true, _, true)) => "partial",
            Some((false, status, _))
                if matches!(status.as_str(), "FAILED" | "SOURCE_EXPIRED" | "CANCELLED") =>
            {
                "partial"
            }
            Some(_) => "processing",
            None => "unavailable",
        }
    };
    let rows = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (Uuid, i32, String, String, i64, String, Option<String>, bool, i64, i64, bool)>(
        "SELECT event.object_id,event.ordinal,event.kind,event.direction,event.event_at_ms,event.completeness,event.reason,event.body_available AND object.expires_at_ms>$2 AND object.state='COMMITTED',event.first_frame,event.end_frame_exclusive,(object.expires_at_ms>$2 AND object.state='COMMITTED') FROM recording_audit_events AS event JOIN recording_media_objects AS object USING(object_id) JOIN recording_generations AS generation USING(generation_id) JOIN data.actor_recordings AS recording USING(recording_id) WHERE generation.recording_id=$1 AND recording.user_id=$5 AND generation.tombstoned_at_ms IS NULL AND event.metadata_expires_at_ms>$2 AND ($3::UUID IS NULL OR (event.object_id,event.ordinal)>($3,$4)) ORDER BY event.object_id,event.ordinal LIMIT 256"
    ).bind(recording).bind(now_epoch_millis()).bind(cursor.object).bind(cursor.ordinal as i32).bind(owner).fetch_all(conn).await.map_err(AppError::from)
    }).await?;
    let events: Vec<Value> = rows.iter().map(|row|
        json!({"object":row.0,"ordinal":row.1,"kind":row.2,"direction":row.3,"timestampMs":row.4,
            "completeness":row.5,"reason":row.6,"bodyAvailable":row.7,"firstFrame":row.8,"endFrameExclusive":row.9,"detailAvailable":row.10})).collect();
    let next = if rows.len() == 256 {
        rows.last()
            .map(|row| json!({"object":row.0,"ordinal":row.1}))
    } else {
        None
    };
    Ok(json!({"events":events,"next":next,"coverage":coverage}))
}

async fn file_part_access(
    state: &AppState,
    generation: Uuid,
    sequence: i64,
    recording: &str,
) -> Result<(Uuid, String), AppError> {
    state
        .data_access
        .database()
        .in_context(async |conn| {
            sqlx::query_as::<_, (Uuid, String)>(
            "SELECT part.storage_operation_id,part.wrapped_dek FROM recording_media_objects part
             JOIN recording_generations generation USING(generation_id)
             JOIN data.actor_recordings recording USING(recording_id)
             WHERE recording.recording_id=$4 AND part.generation_id=$1 AND part.kind='AUDIT_FILE'
             AND part.sequence=$2 AND part.state='COMMITTED' AND part.expires_at_ms>$3
             AND generation.tombstoned_at_ms IS NULL"
        ).bind(generation).bind(sequence).bind(now_epoch_millis()).bind(recording)
         .fetch_optional(conn).await.map_err(AppError::from)
        })
        .await?
        .ok_or_else(|| AppError::NotFound("审计文件分块不可用".into()))
}

/// 消费用途绑定的一次性 op-token 后读取一个事件，并先完成访问审计再返回正文。
pub async fn body(
    state: &AppState,
    headers: &HeaderMap,
    recording: &str,
    object: Uuid,
    request: AuditBodyRequest,
) -> Result<Response, AppError> {
    if request.ordinal > 100000 || request.authorization_token.len() > 512 {
        return Err(AppError::BadRequest("审计原文请求无效".into()));
    }
    let principal = IamService::new(state.clone()).authenticate(headers).await?;
    check_silent_entry(
        state,
        principal.tenant_id.ok_or(AppError::Unauthorized)?,
        &principal.session_id,
        recording,
    )
    .await?;
    let scope = format!(
        "remote.recording.audit.{}:{}:{}:{}",
        request.purpose.name(),
        recording,
        object,
        request.ordinal
    );
    AuthService::new(state.clone())
        .consume_op_token(headers, &request.authorization_token, &scope)
        .await?;
    let (operation, wrapped, generation, metadata) = state
        .data_access
        .database()
        .in_context(async |conn| {
            sqlx::query_as::<_, (Uuid, Option<String>, Uuid, Value)>(include_str!(
                "../repository/recording-audit-detail.sql"
            ))
            .bind(recording)
            .bind(&principal.user_id)
            .bind(object)
            .bind(request.ordinal as i32)
            .bind(now_epoch_millis())
            .fetch_optional(conn)
            .await
            .map_err(AppError::from)
        })
        .await?
        .ok_or_else(|| AppError::NotFound("审计属性不可用或已到期".into()))?;
    let Some(wrapped) = wrapped else {
        if request.binary || !matches!(request.purpose, AuditPurpose::View) {
            return Err(AppError::NotFound("审计正文不可用或已到期".into()));
        }
        record_event_access(state, &principal, recording, object, &request, true).await?;
        return Ok((
            [
                (header::CACHE_CONTROL, "private, no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            axum::Json(crate::response::ApiResponse::ok(metadata)),
        )
            .into_response());
    };
    let bytes = super::storage_executor::StorageExecutorService::read_derived(
        operation,
        &super::recordings::unwrap_dek(state, &wrapped)?,
    )
    .await?;
    let events: Vec<Value> = serde_json::from_slice(&bytes).map_err(AppError::internal_from)?;
    let event = events
        .get(request.ordinal as usize)
        .ok_or(AppError::Internal)?;
    let text = event["body"].as_str();
    let segmented = event["fileParts"].as_array().is_some_and(|p| !p.is_empty());
    if request.binary
        && (!matches!(request.purpose, AuditPurpose::Download) || event["kind"] != "FILE")
    {
        return Err(AppError::BadRequest("仅文件下载支持二进制响应".into()));
    }
    if text.is_none()
        && !(request.binary && segmented)
        && !matches!(request.purpose, AuditPurpose::View)
    {
        return Err(AppError::NotFound("该事件没有可用正文".into()));
    }
    if event["kind"] == "FILE" && matches!(request.purpose, AuditPurpose::Copy) {
        return Err(AppError::BadRequest("文件原文仅支持授权下载".into()));
    }
    record_event_access(state, &principal, recording, object, &request, false).await?;
    if request.binary {
        let (size, body) = if segmented {
            let parts: Vec<i64> = serde_json::from_value(event["fileParts"].clone())
                .map_err(AppError::internal_from)?;
            let size = event["fileBytes"]
                .as_u64()
                .filter(|s| (1..=FILE_LIMIT as u64).contains(s))
                .ok_or(AppError::Internal)?;
            if parts.is_empty()
                || !parts.iter().all(|p| *p >= FILE_PART_BASE as i64)
                || !parts.windows(2).all(|w| w[0] < w[1])
            {
                return Err(AppError::Internal);
            }
            let tenant = principal.tenant_id.ok_or(AppError::Unauthorized)?;
            let stream = futures_util::stream::try_unfold(
                (
                    state.clone(),
                    parts.into_iter(),
                    size,
                    principal.session_id.clone(),
                    recording.to_owned(),
                ),
                move |(state, mut parts, remaining, session, recording)| async move {
                    let Some(sequence) = parts.next() else {
                        return if remaining == 0 {
                            Ok(None)
                        } else {
                            Err(AppError::Internal)
                        };
                    };
                    check_silent_entry(&state, tenant, &session, &recording).await?;
                    let (operation, wrapped) =
                        file_part_access(&state, generation, sequence, &recording).await?;
                    let data = super::storage_executor::StorageExecutorService::read_derived(
                        operation,
                        &super::recordings::unwrap_dek(&state, &wrapped)?,
                    )
                    .await?;
                    check_silent_entry(&state, tenant, &session, &recording).await?;
                    if file_part_access(&state, generation, sequence, &recording)
                        .await?
                        .0
                        != operation
                    {
                        return Err(AppError::NotFound("审计文件分块已失效".into()));
                    }
                    let remaining = remaining
                        .checked_sub(data.len() as u64)
                        .ok_or(AppError::Internal)?;
                    if data.is_empty() || (remaining == 0) != (parts.len() == 0) {
                        return Err(AppError::Internal);
                    }
                    Ok(Some((data, (state, parts, remaining, session, recording))))
                },
            );
            let stream = super::recordings::guarded_download(
                state.clone(),
                principal,
                "POST:/api/v1/remote/recordings/{recordingId}/audit/{objectId}/body",
                stream,
            )?;
            (size, Body::from_stream(stream))
        } else {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(text.ok_or(AppError::Internal)?)
                .map_err(AppError::internal_from)?;
            (bytes.len() as u64, Body::from(bytes))
        };
        return Response::builder()
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_DISPOSITION, "attachment")
            .header(header::CONTENT_LENGTH, size)
            .header(header::CACHE_CONTROL, "private, no-store")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(
                "x-audit-filename",
                base64::engine::general_purpose::STANDARD.encode(
                    event["fileName"]
                        .as_str()
                        .unwrap_or("audit-file")
                        .as_bytes(),
                ),
            )
            .body(body)
            .map_err(AppError::internal_from);
    }
    Ok(([(header::CACHE_CONTROL, "private, no-store"),(header::X_CONTENT_TYPE_OPTIONS,"nosniff")],axum::Json(crate::response::ApiResponse::ok(
        json!({"body":if event["kind"]=="FILE" && matches!(request.purpose,AuditPurpose::View) {None} else {text},
            "purpose":request.purpose,"fileName":event["fileName"],"mimeType":event["mimeType"],"fileBytes":event["fileBytes"],
            "firstFrame":event["firstFrame"],"endFrameExclusive":event["endFrameExclusive"],
            "confidence":event["confidence"],"reason":event["reason"],
            "encoding":if event["kind"]=="FILE" {"base64"} else {"utf8"}}),
    ))).into_response())
}

async fn record_event_access(
    state: &AppState,
    principal: &crate::domain::iam::AuthorizedPrincipal,
    recording: &str,
    object: Uuid,
    request: &AuditBodyRequest,
    metadata_only: bool,
) -> Result<(), AppError> {
    let mut transaction = state.data_access.database().begin().await?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut transaction,
            principal,
            "remote.recording.audit_body_access",
            if metadata_only { "查看录像审计索引属性" } else { "读取录像审计正文" },
            recording,
            &json!({"object":object,"ordinal":request.ordinal,"purpose":request.purpose,"metadataOnly":metadata_only}),
        )
        .await?;
    transaction.commit().await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditPageRequest {
    pub authorization_token: String,
    pub object: Option<Uuid>,
    #[serde(default)]
    pub ordinal: u32,
}

/// 页面级短时授权只允许当前录像的有界一页；正文不进入数据库或普通日志。
pub async fn page(
    state: &AppState,
    headers: &HeaderMap,
    recording: &str,
    request: AuditPageRequest,
) -> Result<Value, AppError> {
    if request.authorization_token.len() > 512 {
        return Err(AppError::BadRequest("审计原文请求无效".into()));
    }
    let principal = IamService::new(state.clone()).authenticate(headers).await?;
    check_silent_entry(
        state,
        principal.tenant_id.ok_or(AppError::Unauthorized)?,
        &principal.session_id,
        recording,
    )
    .await?;
    AuthService::new(state.clone())
        .consume_op_token(
            headers,
            &request.authorization_token,
            &format!("remote.recording.audit.view:{recording}"),
        )
        .await?;
    crate::repository::remote::RemoteRepository::new(state.data_access.database().clone())
        .find_recording_for_user(recording, &principal.user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("录像不存在".into()))?;
    let mut page = list(
        state,
        recording,
        &principal.user_id,
        AuditCursor {
            object: request.object,
            ordinal: request.ordinal,
        },
    )
    .await?;
    let mut cache = std::collections::HashMap::<Uuid, Vec<Value>>::new();
    let mut remaining = AUDIT_PAGE_TEXT_BYTES;
    let mut cutoff = None;
    for (index, row) in page["events"]
        .as_array_mut()
        .ok_or(AppError::Internal)?
        .iter_mut()
        .enumerate()
    {
        if row["kind"] == "FILE" || row["bodyAvailable"] != true {
            continue;
        }
        let object: Uuid = row["object"]
            .as_str()
            .ok_or(AppError::Internal)?
            .parse()
            .map_err(AppError::internal_from)?;
        let cache_full = cache.len() >= 4;
        if let std::collections::hash_map::Entry::Vacant(entry) = cache.entry(object) {
            if cache_full {
                cutoff = Some(index);
                break;
            }
            let (operation, wrapped) = state.data_access.database().in_context(async |conn| {
        sqlx::query_as::<_, (Uuid, String)>(
                "SELECT object.storage_operation_id,object.wrapped_dek FROM recording_media_objects object JOIN recording_generations generation USING(generation_id) JOIN data.actor_recordings recording USING(recording_id) WHERE object.object_id=$1 AND recording.recording_id=$2 AND recording.user_id=$3 AND object.state='COMMITTED' AND object.expires_at_ms>$4 AND generation.tombstoned_at_ms IS NULL"
            ).bind(object).bind(recording).bind(&principal.user_id).bind(now_epoch_millis()).fetch_optional(conn).await.map_err(AppError::from)
    }).await?.ok_or(AppError::Unauthorized)?;
            let bytes = super::storage_executor::StorageExecutorService::read_derived(
                operation,
                &super::recordings::unwrap_dek(state, &wrapped)?,
            )
            .await?;
            entry.insert(serde_json::from_slice(&bytes).map_err(AppError::internal_from)?);
        }
        if let Some(text) = cache[&object]
            .get(row["ordinal"].as_u64().ok_or(AppError::Internal)? as usize)
            .and_then(|event| event["body"].as_str())
            && !include_page_text(row, text, &mut remaining)
        {
            cutoff = Some(index);
            break;
        }
    }
    if let Some(index) = cutoff {
        let rows = page["events"].as_array_mut().ok_or(AppError::Internal)?;
        rows.truncate(index);
        let last = rows.last().ok_or(AppError::Internal)?;
        page["next"] = json!({"object": last["object"], "ordinal": last["ordinal"]});
    }
    let mut transaction = state.data_access.database().begin().await?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut transaction,
            &principal,
            "remote.recording.audit_page_access",
            "查看录像内容审计页",
            recording,
            &json!({"eventCount":page["events"].as_array().map(Vec::len)}),
        )
        .await?;
    transaction.commit().await?;
    Ok(page)
}
