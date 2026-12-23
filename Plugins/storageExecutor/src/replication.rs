//! 复制任务的内部实现。
//!
//! 字节调用方只使用 `start`、`append`、`finish`、`open_read` 和 `delete`；本模块隐藏
//! job 租约、退避、墓碑重检和本地密文校验。后续远端 Adapter 只能从此处消费已验证的
//! 密文字节，不能绕过对象状态机。

use std::path::{Component, Path};
use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use super::{App, ChunkDigest, now_ms, object_digest, remove_operation_files, sha256_hex};

mod s3;
mod sftp;
mod webdav;

const MAX_BATCH_SIZE: usize = 64;
const MAX_BACKOFF_SECONDS: i64 = 24 * 60 * 60;

#[derive(Debug, sqlx::FromRow)]
struct ClaimedJob {
    job_id: Uuid,
    operation_id: Uuid,
    target_name: String,
    target_kind: String,
    action: String,
    attempts: i32,
    max_retries: i32,
    retry_base_seconds: i32,
    object_digest: Option<String>,
    target_endpoint: Option<String>,
    target_base_path: String,
    credential_ref: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct LocalChunk {
    sequence: i64,
    ciphertext_sha256: String,
    encrypted_size: i64,
    object_path: String,
}

#[derive(Debug)]
struct CiphertextChunk {
    sequence: i64,
    ciphertext_sha256: String,
    bytes: Vec<u8>,
}

#[derive(Debug)]
enum JobError {
    AdapterUnavailable,
    IntegrityMismatch,
    LocalObjectMissing,
    StorageUnavailable,
    InvalidTarget,
    CredentialUnavailable,
    RemoteRejected,
}

impl JobError {
    fn code(&self) -> &'static str {
        match self {
            Self::AdapterUnavailable => "adapter_unavailable",
            Self::IntegrityMismatch => "integrity_mismatch",
            Self::LocalObjectMissing => "local_object_missing",
            Self::StorageUnavailable => "storage_unavailable",
            Self::InvalidTarget => "invalid_target",
            Self::CredentialUnavailable => "credential_unavailable",
            Self::RemoteRejected => "remote_rejected",
        }
    }
}

/// 长驻 Worker 不接受外部连接；每个循环至多领取固定数量任务，避免复制高峰饿死 socket I/O。
pub(super) async fn run(app: Arc<App>) {
    let interval = Duration::from_secs(app.config.storage.worker_interval_seconds);
    loop {
        for _ in 0..MAX_BATCH_SIZE {
            match claim_next_job(&app).await {
                Ok(Some(job)) => process_job(&app, job).await,
                Ok(None) => break,
                Err(_) => {
                    tracing::warn!(error_kind = "storage_replication", "复制任务领取失败");
                    break;
                }
            }
        }
        tokio::time::sleep(interval).await;
    }
}

async fn claim_next_job(app: &App) -> Result<Option<ClaimedJob>, sqlx::Error> {
    let now = now_ms();
    let lease_expires_at = now + app.config.storage.job_lease_seconds as i64 * 1000;
    let job =
        sqlx::query_as::<_, ClaimedJob>("SELECT * FROM api.claim_storage_replication_job($1, $2)")
            .bind(now)
            .bind(lease_expires_at)
            .fetch_optional(&app.pool)
            .await?;
    Ok(job)
}

async fn process_job(app: &App, job: ClaimedJob) {
    // 只在读取状态时持有数据库行锁；网络和文件操作不能放在事务内，避免完成/失败
    // 回写使用的独立连接等待锁而形成死锁。墓碑提交后，完成函数会把迟到的 PUT
    // 转成取消并重新排队 DELETE。
    let state = match app.pool.begin().await {
        Ok(mut transaction) => {
            let locked = sqlx::query_scalar::<_, String>(
                "SELECT state FROM api.lock_storage_operation($1, FALSE)",
            )
            .bind(job.operation_id.to_string())
            .fetch_optional(&mut *transaction)
            .await;
            match locked {
                Ok(Some(state)) => transaction.commit().await.ok().map(|()| state),
                _ => {
                    let _ = transaction.rollback().await;
                    None
                }
            }
        }
        Err(_) => None,
    };
    let Some(state) = state else {
        return;
    };
    if state == "DELETED" && job.action != "DELETE" {
        let _ = complete_job(app, &job).await;
        return;
    }
    let result = match (job.target_kind.as_str(), job.action.as_str()) {
        ("LOCAL", "REPLICATE" | "REPAIR") => verify_local_replica(app, &job).await,
        ("LOCAL", "DELETE") => {
            remove_operation_files(&local_replica_root(app, &job), job.operation_id)
                .await
                .map_err(|_| JobError::StorageUnavailable)
        }
        ("S3", _) => s3::execute(app, &job).await,
        ("SFTP", _) => sftp::execute(app, &job).await,
        ("WEBDAV", _) => webdav::execute(app, &job).await,
        _ => Err(JobError::AdapterUnavailable),
    };
    match result {
        Ok(()) => {
            if complete_job(app, &job).await.is_err() {
                tracing::warn!(
                    error_kind = "storage_replication",
                    "复制任务完成状态写入失败"
                );
            }
        }
        Err(error) => {
            if fail_job(app, &job, error).await.is_err() {
                tracing::warn!(
                    error_kind = "storage_replication",
                    "复制任务失败状态写入失败"
                );
            }
        }
    }
}

fn local_replica_root(app: &App, job: &ClaimedJob) -> std::path::PathBuf {
    if job.target_name == "local-encrypted" {
        app.config.storage.local_root.clone()
    } else {
        app.config
            .storage
            .local_root
            .join(".replicas")
            .join(&job.target_name)
    }
}

async fn verify_local_replica(app: &App, job: &ClaimedJob) -> Result<(), JobError> {
    let chunks = load_verified_ciphertext_chunks(app, job).await?;
    if job.target_name != "local-encrypted" {
        let dir = local_replica_root(app, job).join(job.operation_id.to_string());
        for chunk in chunks {
            super::write_private_file(
                &dir.join(format!("{:020}.chunk", chunk.sequence)),
                &chunk.bytes,
            )
            .await
            .map_err(|_| JobError::StorageUnavailable)?;
        }
    }
    Ok(())
}

async fn load_verified_ciphertext_chunks(
    app: &App,
    job: &ClaimedJob,
) -> Result<Vec<CiphertextChunk>, JobError> {
    let chunks = sqlx::query_as::<_, LocalChunk>(
        r#"
        SELECT sequence, ciphertext_sha256, encrypted_size, object_path
        FROM storage_chunks
        WHERE operation_id = $1
        ORDER BY sequence
        "#,
    )
    .bind(job.operation_id)
    .fetch_all(&app.pool)
    .await
    .map_err(|_| JobError::StorageUnavailable)?;
    let mut digest_chunks = Vec::with_capacity(chunks.len());
    let mut ciphertext_chunks = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let path = resolve_local_chunk_path(
            &app.config.storage.local_root,
            job.operation_id,
            &chunk.object_path,
        )
        .ok_or(JobError::IntegrityMismatch)?;
        let encrypted = tokio::fs::read(path)
            .await
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => JobError::LocalObjectMissing,
                _ => JobError::StorageUnavailable,
            })?;
        if encrypted.len() != chunk.encrypted_size as usize
            || sha256_hex(&encrypted) != chunk.ciphertext_sha256
        {
            return Err(JobError::IntegrityMismatch);
        }
        digest_chunks.push(ChunkDigest {
            sequence: chunk.sequence,
            ciphertext_sha256: chunk.ciphertext_sha256.clone(),
            encrypted_size: chunk.encrypted_size,
        });
        ciphertext_chunks.push(CiphertextChunk {
            sequence: chunk.sequence,
            ciphertext_sha256: chunk.ciphertext_sha256,
            bytes: encrypted,
        });
    }
    let actual_digest = object_digest(&digest_chunks);
    if job.object_digest.as_deref() != Some(actual_digest.as_str()) {
        return Err(JobError::IntegrityMismatch);
    }
    Ok(ciphertext_chunks)
}

async fn complete_job(app: &App, job: &ClaimedJob) -> Result<(), sqlx::Error> {
    let now = now_ms();
    let completed = sqlx::query_scalar::<_, bool>(
        "SELECT api.complete_storage_replication_job($1, $2, $3, $4, $5, $6)",
    )
    .bind(job.job_id)
    .bind(job.operation_id)
    .bind(&job.target_name)
    .bind(&job.action)
    .bind(job.attempts)
    .bind(now)
    .fetch_one(&app.pool)
    .await?;
    completed.then_some(()).ok_or(sqlx::Error::RowNotFound)
}

async fn fail_job(app: &App, job: &ClaimedJob, error: JobError) -> Result<(), sqlx::Error> {
    let now = now_ms();
    let terminal = job.attempts > job.max_retries;
    let available_at = if terminal {
        now
    } else {
        now + retry_delay_ms(job.retry_base_seconds, job.attempts)
    };
    let failed = sqlx::query_scalar::<_, bool>(
        "SELECT api.fail_storage_replication_job($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(job.job_id)
    .bind(job.operation_id)
    .bind(&job.target_name)
    .bind(error.code())
    .bind(available_at)
    .bind(terminal)
    .bind(job.attempts)
    .bind(now)
    .fetch_one(&app.pool)
    .await?;
    failed.then_some(()).ok_or(sqlx::Error::RowNotFound)
}

fn resolve_local_chunk_path(
    local_root: &Path,
    operation_id: Uuid,
    object_path: &str,
) -> Option<std::path::PathBuf> {
    let path = Path::new(object_path);
    let mut components = path.components();
    let operation_component = components.next()?;
    let operation_name = operation_id.to_string();
    if operation_component.as_os_str() != std::ffi::OsStr::new(&operation_name) {
        return None;
    }
    if components.clone().next().is_none()
        || components.any(|component| !matches!(component, Component::Normal(_)))
    {
        return None;
    }
    Some(local_root.join(path))
}

fn retry_delay_ms(retry_base_seconds: i32, attempts: i32) -> i64 {
    let exponent = attempts.saturating_sub(1).clamp(0, 16) as u32;
    let seconds = i64::from(retry_base_seconds).saturating_mul(1_i64 << exponent);
    seconds.min(MAX_BACKOFF_SECONDS).saturating_mul(1000)
}

pub(super) fn is_valid_target_base_path(value: &str) -> bool {
    value.len() <= 256 && normalize_target_base_path(value).is_ok()
}

fn normalize_target_base_path(value: &str) -> Result<String, JobError> {
    if value.is_empty() || value.len() > 321 || value.starts_with('/') || value.ends_with('/') {
        return Err(JobError::InvalidTarget);
    }
    let mut output = Vec::new();
    for segment in value.split('/') {
        if segment.is_empty()
            || matches!(segment, "." | "..")
            || segment.len() > 64
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(JobError::InvalidTarget);
        }
        output.push(segment);
    }
    Ok(output.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_is_exponential_and_bounded() {
        assert_eq!(retry_delay_ms(30, 1), 30_000);
        assert_eq!(retry_delay_ms(30, 2), 60_000);
        assert_eq!(retry_delay_ms(30, 99), MAX_BACKOFF_SECONDS * 1000);
    }

    #[test]
    fn local_chunk_path_rejects_escaped_or_foreign_operation_paths() {
        let operation_id =
            Uuid::parse_str("00000000-0000-0000-0000-000000000001").expect("固定 UUID 应合法");
        let root = Path::new("/var/lib/adms/storage");
        assert!(
            resolve_local_chunk_path(
                root,
                operation_id,
                "00000000-0000-0000-0000-000000000001/00000000000000000000.chunk"
            )
            .is_some()
        );
        assert!(resolve_local_chunk_path(root, operation_id, "../secret").is_none());
        assert!(
            resolve_local_chunk_path(
                root,
                operation_id,
                "00000000-0000-0000-0000-000000000002/00000000000000000000.chunk"
            )
            .is_none()
        );
    }

    #[test]
    fn job_error_codes_are_stable_and_non_sensitive() {
        assert_eq!(JobError::IntegrityMismatch.code(), "integrity_mismatch");
        assert_eq!(JobError::AdapterUnavailable.code(), "adapter_unavailable");
    }
}
