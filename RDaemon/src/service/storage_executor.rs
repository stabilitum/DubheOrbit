//! RDaemon 到 StorageExecutor 的最小管理面客户端。
//!
//! RDaemon 不连接 `adms_storage`，只通过固定 Unix socket 转发已完成认证和授权的管理
//! 请求。StorageExecutor 仍以 peer credentials 作为第二道边界，拒绝 Gateway 的管理动作。

use std::time::Duration;

use base64::Engine;
use rand_core::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::domain::storage::{
    SaveStoragePolicyRequest, SaveStorageTargetRequest, StorageConfigurationView,
};
use crate::error::AppError;

const STORAGE_EXECUTOR_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STORAGE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const SITE_LOGO_NAMESPACE: &str = "site_logo";
const SITE_LOGO_POLICY: &str = "site-logo-default";
const SITE_LOGO_CHUNK_BYTES: usize = 512 * 1024;
const MAX_SITE_LOGO_CHUNKS: u64 = 16;
const MAX_SITE_LOGO_READ_BYTES: usize = 8 * 1024 * 1024;

/// 所有头像共用受控 namespace；用户隔离由主库对象句柄、DEK 和会话授权保证。
const AVATAR_NAMESPACE: &str = "avatar";
/// 头像使用的存储策略名。
const AVATAR_POLICY: &str = "avatar-default";
/// 头像分块大小：与 LOGO 一致，避免两套分块语义。
const AVATAR_CHUNK_BYTES: usize = 512 * 1024;
/// 头像最多分块数：1.2 MiB ÷ 512 KiB 向上取整为 3 块。
const MAX_AVATAR_CHUNKS: u64 = 3;
pub struct StorageExecutorService;

/// FIX-12：RDaemon → StorageExecutor 的 HMAC 凭据。
///
/// 该模块是以自由函数组织的静态客户端（无 `AppState` 入参），故密钥在启动期由
/// `AppState` 构造流程调用 [`set_hmac_secret`] 注入一次。**未注入时所有请求都无法签名**，
/// 因而必定被执行面拒绝——fail-closed，不会退化为无签名放行。
static STORAGE_EXECUTOR_HMAC_SECRET: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static STORAGE_EXECUTOR_SOCKET_PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// 注入 StorageExecutor 调用密钥。重复注入返回错误，避免运行期被静默改签。
pub fn set_hmac_secret(secret: &str) -> Result<(), AppError> {
    if secret.is_empty() {
        return Err(AppError::Config(
            "StorageExecutor HMAC 密钥不得为空".to_string(),
        ));
    }
    STORAGE_EXECUTOR_HMAC_SECRET
        .set(secret.to_string())
        .map_err(|_| AppError::Config("StorageExecutor HMAC 密钥重复注入".to_string()))
}

/// 注入 StorageExecutor socket 路径，确保运行时配置真正驱动 IPC 连接。
pub fn set_socket_path(path: &str) -> Result<(), AppError> {
    if path.trim().is_empty() || !path.starts_with('/') {
        return Err(AppError::Config(
            "StorageExecutor socket 路径非法".to_string(),
        ));
    }
    STORAGE_EXECUTOR_SOCKET_PATH
        .set(path.to_string())
        .map_err(|_| AppError::Config("StorageExecutor socket 路径重复注入".to_string()))
}

fn hmac_secret() -> Result<&'static str, AppError> {
    STORAGE_EXECUTOR_HMAC_SECRET
        .get()
        .map(String::as_str)
        .ok_or_else(|| AppError::Config("StorageExecutor HMAC 密钥未注入".to_string()))
}

fn socket_path() -> Result<&'static str, AppError> {
    STORAGE_EXECUTOR_SOCKET_PATH
        .get()
        .map(String::as_str)
        .ok_or_else(|| AppError::Config("StorageExecutor socket 路径未注入".to_string()))
}

/// 构造带签名的信封。
///
/// 算法与线路格式集中在 [`crate::ipc_signing`]——控制面与独立 Gateway 必须产出同一种信封，
/// 否则同一条 socket 上会出现两种格式。此处只负责把该模块的错误映射为本模块的 `AppError`。
fn sign_request<T: Serialize>(request: &T) -> Result<Vec<u8>, AppError> {
    let secret = hmac_secret()?;
    crate::ipc_signing::sign_envelope(secret, request)
        .map_err(|_| AppError::Config("StorageExecutor 请求签名失败".to_string()))
}

#[derive(Debug, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Request<'a> {
    AbortRaw {
        operation_id: &'a str,
    },
    ListConfiguration,
    UpsertTarget {
        name: &'a str,
        kind: &'a str,
        endpoint: &'a Option<String>,
        base_path: &'a str,
        credential_ref: &'a Option<String>,
        enabled: bool,
    },
    FormatReplica {
        policy: &'a str,
        target: &'a str,
    },
    UpsertPolicy {
        name: &'a str,
        namespace: &'a str,
        retention_days: Option<i32>,
        max_retries: i32,
        retry_base_seconds: i32,
        targets: &'a [crate::domain::storage::SaveStoragePolicyTargetRequest],
    },
    Start {
        operation_id: &'a str,
        // 执行面独立校验允许矩阵，调用方不能借 namespace 扩大读写权限。
        namespace: &'a str,
        profile: &'a str,
        dek_base64: &'a str,
        max_bytes: u64,
    },
    Append {
        capability: &'a str,
        sequence: u64,
        data_base64: &'a str,
    },
    Finish {
        capability: &'a str,
        state: &'static str,
    },
    GrantRead {
        operation_id: &'a str,
        dek_base64: &'a str,
    },
    GrantCommittedRead {
        operation_id: &'a str,
        dek_base64: &'a str,
    },
    GrantWorkerRead {
        operation_id: &'a str,
        dek_base64: &'a str,
    },
    InspectSealed {
        operation_id: &'a str,
    },
    InspectRecordingState {
        operation_id: &'a str,
    },
    SetExpiry {
        operation_id: &'a str,
        expires_at_ms: i64,
    },
    HoldRecording {
        operation_id: &'a str,
        until_ms: i64,
    },
    InspectRawChunk {
        operation_id: &'a str,
        sequence: u64,
    },
    OpenRead {
        capability: &'a str,
        sequence: u64,
    },
    Delete {
        operation_id: &'a str,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Response<T> {
    ok: bool,
    error: Option<String>,
    capability: Option<String>,
    accepted_bytes: Option<u64>,
    chunk_count: Option<u64>,
    next_frame: Option<u64>,
    plaintext_chunk_base64: Option<String>,
    data: Option<T>,
}

pub struct RecordingReadGrant {
    pub accepted_bytes: Option<u64>,
    pub capability: String,
    pub chunk_count: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SealedRecordingInfo {
    pub finished_at_ms: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordingStateInfo {
    pub state: String,
    pub capability_expires_at_ms: i64,
    pub retention_expires_at_ms: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawChunkInfo {
    pub sha256: String,
}

/// 已经由 StorageExecutor 加密完成的站点 LOGO。DEK 仅在调用方内存中短暂存在，
/// 由 SystemService 使用现有 credential cipher 包装后再保存到业务元数据。
pub struct StoredSiteLogo {
    pub operation_id: uuid::Uuid,
    pub dek: [u8; 32],
}

async fn configuration() -> Result<StorageConfigurationView, AppError> {
    let response: Response<StorageConfigurationView> = exchange(Request::ListConfiguration).await?;
    response
        .data
        .ok_or_else(|| AppError::Config("StorageExecutor 返回缺少配置数据".to_string()))
}

async fn save_target(request: &SaveStorageTargetRequest) -> Result<(), AppError> {
    let response: Response<()> = exchange(Request::UpsertTarget {
        name: &request.name,
        kind: &request.kind,
        endpoint: &request.endpoint,
        base_path: &request.base_path,
        credential_ref: &request.credential_ref,
        enabled: request.enabled,
    })
    .await?;
    ensure_ok(response)
}

async fn save_policy(request: &SaveStoragePolicyRequest) -> Result<(), AppError> {
    let response: Response<()> = exchange(Request::UpsertPolicy {
        name: &request.name,
        namespace: &request.namespace,
        retention_days: request.retention_days,
        max_retries: request.max_retries,
        retry_base_seconds: request.retry_base_seconds,
        targets: &request.targets,
    })
    .await?;
    ensure_ok(response)
}

impl StorageExecutorService {
    pub async fn format_replica(policy: &str, target: &str) -> Result<i64, AppError> {
        #[derive(Deserialize)]
        struct Count {
            queued: i64,
        }
        let r: Response<Count> = exchange(Request::FormatReplica { policy, target }).await?;
        if !r.ok {
            return Err(response_error(r));
        }
        r.data.map(|v| v.queued).ok_or(AppError::Internal)
    }
    /// 连接未建立或录像入口失败时终止未封存 raw；不需要把写能力交回 Gateway。
    pub async fn abort_raw(operation: uuid::Uuid) -> Result<(), AppError> {
        let response: Response<()> = exchange(Request::AbortRaw {
            operation_id: &operation.to_string(),
        })
        .await?;
        ensure_ok(response)
    }

    pub async fn raw_chunk_watermark(
        operation: uuid::Uuid,
        sequence: u64,
    ) -> Result<u64, AppError> {
        let id = operation.to_string();
        let response: Response<RawChunkInfo> = exchange(Request::InspectRawChunk {
            operation_id: &id,
            sequence,
        })
        .await?;
        if !response.ok {
            return Err(response_error(response));
        }
        response.next_frame.ok_or(AppError::Internal)
    }
    pub async fn raw_chunk_digest(
        operation: uuid::Uuid,
        sequence: u64,
    ) -> Result<RawChunkInfo, AppError> {
        let response: Response<RawChunkInfo> = exchange(Request::InspectRawChunk {
            operation_id: &operation.to_string(),
            sequence,
        })
        .await?;
        if !response.ok {
            return Err(response_error(response));
        }
        response.data.ok_or(AppError::Internal)
    }
    /// 流式响应只保留当前加密分块解密结果，禁止把整片视频收集为 Vec。
    pub async fn read_granted_chunk(capability: &str, sequence: u64) -> Result<Vec<u8>, AppError> {
        let response: Response<()> = exchange(Request::OpenRead {
            capability,
            sequence,
        })
        .await?;
        if !response.ok {
            return Err(response_error(response));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(response.plaintext_chunk_base64.ok_or(AppError::Internal)?)
            .map_err(AppError::internal_from)?;
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err(AppError::Internal);
        }
        Ok(bytes)
    }
    pub async fn set_recording_expiry(operation: uuid::Uuid, expiry: i64) -> Result<(), AppError> {
        let id = operation.to_string();
        let response: Response<()> = exchange(Request::SetExpiry {
            operation_id: &id,
            expires_at_ms: expiry,
        })
        .await?;
        ensure_ok(response)
    }
    /// 仅应用已在主库完成授权与访问审计的限期保留请求；不能复活到期或删除来源。
    pub async fn hold_recording(operation: uuid::Uuid, until_ms: i64) -> Result<(), AppError> {
        let id = operation.to_string();
        let response: Response<()> = exchange(Request::HoldRecording {
            operation_id: &id,
            until_ms,
        })
        .await?;
        ensure_ok(response)
    }
    pub async fn grant_worker_read(
        id: uuid::Uuid,
        dek: &[u8; 32],
    ) -> Result<RecordingReadGrant, AppError> {
        let id = id.to_string();
        let encoded = base64::engine::general_purpose::STANDARD.encode(dek);
        let response: Response<()> = exchange(Request::GrantWorkerRead {
            operation_id: &id,
            dek_base64: &encoded,
        })
        .await?;
        if !response.ok {
            return Err(response_error(response));
        }
        Ok(RecordingReadGrant {
            accepted_bytes: response.accepted_bytes,
            capability: response.capability.ok_or(AppError::Internal)?,
            chunk_count: response.chunk_count.ok_or(AppError::Internal)?,
        })
    }
    /// 只读取经上层授权且封存的派生对象。单对象有界，整片下载不得在此拼接。
    pub async fn read_derived(id: uuid::Uuid, dek: &[u8; 32]) -> Result<Vec<u8>, AppError> {
        let operation = id.to_string();
        let encoded = base64::engine::general_purpose::STANDARD.encode(dek);
        let grant: Response<()> = exchange(Request::GrantRead {
            operation_id: &operation,
            dek_base64: &encoded,
        })
        .await?;
        if !grant.ok {
            return Err(response_error(grant));
        }
        let capability = grant.capability.ok_or(AppError::Internal)?;
        let chunks = grant.chunk_count.ok_or(AppError::Internal)?;
        if chunks == 0 || chunks > 32 {
            return Err(AppError::Internal);
        }
        let mut bytes = Vec::new();
        for sequence in 0..chunks {
            let response: Response<()> = exchange(Request::OpenRead {
                capability: &capability,
                sequence,
            })
            .await?;
            if !response.ok {
                return Err(response_error(response));
            }
            let body = base64::engine::general_purpose::STANDARD
                .decode(response.plaintext_chunk_base64.ok_or(AppError::Internal)?)
                .map_err(AppError::internal_from)?;
            if body.len() > 1024 * 1024 || bytes.len() + body.len() > 16 * 1024 * 1024 {
                return Err(AppError::Internal);
            }
            bytes.extend_from_slice(&body);
        }
        Ok(bytes)
    }
    /// 控制面授予来源补读，执行面将 capability 绑定录像插件身份。
    pub async fn grant_committed_read(
        operation_id: uuid::Uuid,
        dek: &[u8; 32],
    ) -> Result<RecordingReadGrant, AppError> {
        let id = operation_id.to_string();
        let encoded = base64::engine::general_purpose::STANDARD.encode(dek);
        let response: Response<()> = exchange(Request::GrantCommittedRead {
            operation_id: &id,
            dek_base64: &encoded,
        })
        .await?;
        if !response.ok {
            return Err(response_error(response));
        }
        Ok(RecordingReadGrant {
            accepted_bytes: response.accepted_bytes,
            capability: response.capability.ok_or(AppError::Internal)?,
            chunk_count: response.chunk_count.ok_or(AppError::Internal)?,
        })
    }

    /// 仅创建插件可写的固定 namespace；授权及 wrapped DEK 由调用方持久化。
    pub async fn start_derived(
        id: uuid::Uuid,
        namespace: &str,
        dek: &[u8; 32],
    ) -> Result<String, AppError> {
        if !matches!(
            namespace,
            "recording_preview"
                | "recording_export"
                | "audit_command"
                | "audit_clipboard"
                | "audit_file_metadata"
                | "recording_checkpoint"
        ) {
            return Err(AppError::BadRequest("录像对象类型无效".into()));
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(dek);
        let profile = format!("{namespace}-default");
        let id = id.to_string();
        let response: Response<()> = exchange(Request::Start {
            operation_id: &id,
            namespace,
            profile: &profile,
            dek_base64: &encoded,
            max_bytes: if namespace == "recording_export" {
                64 * 1024 * 1024 * 1024
            } else {
                64 * 1024 * 1024
            },
        })
        .await?;
        if !response.ok {
            return Err(response_error(response));
        }
        response.capability.ok_or(AppError::Internal)
    }

    pub async fn inspect_sealed(id: uuid::Uuid) -> Result<u64, AppError> {
        let id = id.to_string();
        let response: Response<SealedRecordingInfo> =
            exchange(Request::InspectSealed { operation_id: &id }).await?;
        if !response.ok {
            return Err(response_error(response));
        }
        response.chunk_count.ok_or(AppError::Internal)
    }

    /// 只读查询权威写入状态；传输失败不能据此认定来源已经损坏。
    pub async fn recording_state(id: uuid::Uuid) -> Result<RecordingStateInfo, AppError> {
        let id = id.to_string();
        let response: Response<RecordingStateInfo> =
            exchange(Request::InspectRecordingState { operation_id: &id }).await?;
        if !response.ok {
            return Err(response_error(response));
        }
        response.data.ok_or(AppError::Internal)
    }

    pub async fn sealed_recording_info(id: uuid::Uuid) -> Result<SealedRecordingInfo, AppError> {
        let id = id.to_string();
        let response: Response<SealedRecordingInfo> =
            exchange(Request::InspectSealed { operation_id: &id }).await?;
        if !response.ok {
            return Err(response_error(response));
        }
        response.data.ok_or(AppError::Internal)
    }
    pub async fn configuration() -> Result<StorageConfigurationView, AppError> {
        configuration().await
    }

    pub async fn save_target(request: &SaveStorageTargetRequest) -> Result<(), AppError> {
        save_target(request).await
    }

    pub async fn save_policy(request: &SaveStoragePolicyRequest) -> Result<(), AppError> {
        save_policy(request).await
    }

    /// 为一条录像创建只写 capability。DEK 只经受限 Unix socket 进入 StorageExecutor 内存。
    pub async fn start_recording(
        operation_id: uuid::Uuid,
        dek: &[u8; 32],
        _raw_days: u32,
    ) -> Result<String, AppError> {
        // 受管存储策略是新对象保留期的唯一来源，不能与静态 conf.yml 相互阻断。
        let configuration = Self::configuration().await?;
        if !configuration.policies.iter().any(|policy| {
            policy.name == "recording_raw-default" && policy.namespace == "recording_raw"
        }) {
            return Err(AppError::Config("缺少录像 raw 存储策略".into()));
        }
        let operation_id = operation_id.to_string();
        let dek_base64 = base64::engine::general_purpose::STANDARD.encode(dek);
        let response: Response<()> = exchange(Request::Start {
            operation_id: &operation_id,
            namespace: "recording_raw",
            profile: "recording_raw-default",
            dek_base64: &dek_base64,
            max_bytes: 64 * 1024 * 1024 * 1024,
        })
        .await?;
        if !response.ok {
            return Err(response_error(response));
        }
        response
            .capability
            .ok_or_else(|| AppError::Config("StorageExecutor 返回缺少 capability".to_string()))
    }

    /// 仅用于 RDaemon 元数据落库失败时回收刚创建的写操作。
    pub async fn abort_recording(capability: &str) -> Result<(), AppError> {
        let response: Response<()> = exchange(Request::Finish {
            capability,
            state: "ABORTED",
        })
        .await?;
        ensure_ok(response)
    }

    /// 为授权后的回放签发只读 capability。RDaemon 解包 DEK 后仅经 Unix socket 传入
    /// StorageExecutor；派生对象 capability 绑定 RDaemon，用于受授权的媒体流输出。
    pub async fn grant_recording_read(
        operation_id: uuid::Uuid,
        dek: &[u8; 32],
    ) -> Result<RecordingReadGrant, AppError> {
        let operation_id = operation_id.to_string();
        let dek_base64 = base64::engine::general_purpose::STANDARD.encode(dek);
        let response: Response<()> = exchange(Request::GrantRead {
            operation_id: &operation_id,
            dek_base64: &dek_base64,
        })
        .await?;
        if !response.ok {
            return Err(response_error(response));
        }
        Ok(RecordingReadGrant {
            accepted_bytes: response.accepted_bytes,
            capability: response.capability.ok_or_else(|| {
                AppError::Config("StorageExecutor 返回缺少只读 capability".to_string())
            })?,
            chunk_count: response.chunk_count.ok_or_else(|| {
                AppError::Config("StorageExecutor 返回缺少录像分块数量".to_string())
            })?,
        })
    }

    /// 将站点 LOGO 写入 `site_logo` namespace。
    ///
    /// 调用方只提供完整字节；分块、写 capability、Base64 编码、顺序、完成状态和失败收尾
    /// 均封装于此，避免业务模块重现 StorageExecutor 协议细节。
    pub async fn store_site_logo(bytes: &[u8]) -> Result<StoredSiteLogo, AppError> {
        write_object(
            SITE_LOGO_NAMESPACE,
            SITE_LOGO_POLICY,
            SITE_LOGO_CHUNK_BYTES,
            MAX_SITE_LOGO_CHUNKS,
            bytes,
            "logo",
        )
        .await
    }

    /// 将某个用户的头像写入共享 `avatar` namespace。
    ///
    /// 与站点 LOGO 共用 `write_object` 的分块/失败收尾逻辑，只换命名空间、策略与容量边界。
    pub async fn store_user_avatar(bytes: &[u8]) -> Result<StoredSiteLogo, AppError> {
        write_object(
            AVATAR_NAMESPACE,
            AVATAR_POLICY,
            AVATAR_CHUNK_BYTES,
            MAX_AVATAR_CHUNKS,
            bytes,
            "avatar",
        )
        .await
    }

    /// 读取某个用户头像对象的完整字节（UPG-01 方案 A）。
    ///
    /// 复用 [`Self::read_site_logo`] 的读取协议（`GrantRead` → 逐块 `OpenRead`）：读取路径与
    /// 命名空间无关，只需 operation id 与 DEK，故不重复实现一遍逐块校验。
    pub async fn read_user_avatar(
        operation_id: uuid::Uuid,
        dek: &[u8; 32],
    ) -> Result<Vec<u8>, AppError> {
        Self::read_site_logo(operation_id, dek).await
    }

    /// 读取 `site_logo` namespace 的完整对象。RDaemon 是该 namespace 的唯一数据读取者；
    /// StorageExecutor 负责 capability、顺序与逐块认证解密，本方法仅在长度边界内拼接字节。
    pub async fn read_site_logo(
        operation_id: uuid::Uuid,
        dek: &[u8; 32],
    ) -> Result<Vec<u8>, AppError> {
        let operation_id_text = operation_id.to_string();
        let dek_base64 = base64::engine::general_purpose::STANDARD.encode(dek);
        let response: Response<()> = exchange(Request::GrantRead {
            operation_id: &operation_id_text,
            dek_base64: &dek_base64,
        })
        .await?;
        if !response.ok {
            return Err(response_error(response));
        }
        let capability = response.capability.ok_or_else(|| {
            AppError::Config("StorageExecutor 返回缺少站点 LOGO 读取 capability".to_string())
        })?;
        let chunk_count = response.chunk_count.ok_or_else(|| {
            AppError::Config("StorageExecutor 返回缺少站点 LOGO 分块数量".to_string())
        })?;
        if chunk_count == 0 || chunk_count > MAX_SITE_LOGO_CHUNKS {
            return Err(AppError::Config("站点 LOGO 分块数量超出范围".to_string()));
        }
        let mut bytes = Vec::new();
        for sequence in 0..chunk_count {
            let response: Response<()> = exchange(Request::OpenRead {
                capability: &capability,
                sequence,
            })
            .await?;
            if !response.ok {
                return Err(response_error(response));
            }
            let encoded = response.plaintext_chunk_base64.ok_or_else(|| {
                AppError::Config("StorageExecutor 返回缺少站点 LOGO 分块".to_string())
            })?;
            let chunk = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| {
                    AppError::Config("StorageExecutor 返回无效站点 LOGO 分块".to_string())
                })?;
            if chunk.is_empty()
                || chunk.len() > SITE_LOGO_CHUNK_BYTES
                || bytes.len().saturating_add(chunk.len()) > MAX_SITE_LOGO_READ_BYTES
            {
                return Err(AppError::Config("站点 LOGO 分块大小超出范围".to_string()));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    /// 删除一个已不再被当前站点设置引用的 LOGO 对象。此操作只接受 operation id，
    /// StorageExecutor 仍会依据 Unix peer credentials 和 `site_logo` namespace 拒绝越权删除。
    pub async fn delete_site_logo(operation_id: uuid::Uuid) -> Result<(), AppError> {
        delete_object(operation_id).await
    }

    /// 删除一个不再被用户资料引用的头像对象；删除任务由 StorageExecutor 持久化重试。
    pub async fn delete_user_avatar(operation_id: uuid::Uuid) -> Result<(), AppError> {
        delete_object(operation_id).await
    }

    pub async fn delete_recording_object(operation_id: uuid::Uuid) -> Result<(), AppError> {
        delete_object(operation_id).await
    }
}

async fn delete_object(operation_id: uuid::Uuid) -> Result<(), AppError> {
    let operation_id = operation_id.to_string();
    let response: Response<()> = exchange(Request::Delete {
        operation_id: &operation_id,
    })
    .await?;
    ensure_ok(response)
}

/// 通用对象写入：`start` → 逐块 `append` → `finish`，失败时 `ABORTED` 收尾。
///
/// 站点 LOGO 与用户头像**共用**这条路径，仅命名空间、策略与容量边界不同。抽取于此是为了让
/// "分块 + 失败收尾"这类容易写错的协议细节只有一份实现（DRY）。
async fn write_object(
    namespace: &str,
    profile: &str,
    chunk_bytes: usize,
    max_chunks: u64,
    bytes: &[u8],
    label: &str,
) -> Result<StoredSiteLogo, AppError> {
    if bytes.is_empty() {
        return Err(AppError::BadRequest(format!("{label} file is empty")));
    }
    let chunks = bytes.len().div_ceil(chunk_bytes);
    if u64::try_from(chunks).unwrap_or(u64::MAX) > max_chunks {
        return Err(AppError::BadRequest(format!("{label} file is too large")));
    }
    let operation_id = uuid::Uuid::new_v4();
    let mut dek = [0_u8; 32];
    rand_core::OsRng.fill_bytes(&mut dek);
    let capability = start_object(operation_id, namespace, profile, &dek, bytes.len()).await?;

    let write_result = async {
        for (index, chunk) in bytes.chunks(chunk_bytes).enumerate() {
            let sequence = u64::try_from(index)
                .map_err(|_| AppError::Config(format!("{label} 分块序号无效")))?;
            let data_base64 = base64::engine::general_purpose::STANDARD.encode(chunk);
            let response: Response<()> = exchange(Request::Append {
                capability: &capability,
                sequence,
                data_base64: &data_base64,
            })
            .await?;
            ensure_ok(response)?;
        }
        let response: Response<()> = exchange(Request::Finish {
            capability: &capability,
            state: "COMPLETED",
        })
        .await?;
        ensure_ok(response)
    }
    .await;

    if let Err(error) = write_result {
        let _ = finish(&capability, "ABORTED").await;
        return Err(error);
    }
    Ok(StoredSiteLogo { operation_id, dek })
}

async fn start_object(
    operation_id: uuid::Uuid,
    namespace: &str,
    profile: &str,
    dek: &[u8; 32],
    max_bytes: usize,
) -> Result<String, AppError> {
    let operation_id = operation_id.to_string();
    let dek_base64 = base64::engine::general_purpose::STANDARD.encode(dek);
    let max_bytes = u64::try_from(max_bytes)
        .map_err(|_| AppError::BadRequest("uploaded object is too large".to_string()))?;
    let response: Response<()> = exchange(Request::Start {
        operation_id: &operation_id,
        namespace,
        profile,
        dek_base64: &dek_base64,
        max_bytes,
    })
    .await?;
    if !response.ok {
        return Err(response_error(response));
    }
    response
        .capability
        .ok_or_else(|| AppError::Config("StorageExecutor 返回缺少 capability".to_string()))
}

async fn finish(capability: &str, state: &'static str) -> Result<(), AppError> {
    let response: Response<()> = exchange(Request::Finish { capability, state }).await?;
    ensure_ok(response)
}

fn ensure_ok<T>(response: Response<T>) -> Result<(), AppError> {
    if response.ok {
        Ok(())
    } else {
        Err(response_error(response))
    }
}

fn response_error<T>(response: Response<T>) -> AppError {
    match response.error.as_deref() {
        Some("replication_busy") => return AppError::Conflict("副本传输中，请稍后重试".into()),
        Some("protected_replica" | "invalid_policy" | "invalid_target") => {
            return AppError::BadRequest("目标或策略受保护，或配置无效".into());
        }
        _ => (),
    }
    AppError::Config(
        response
            .error
            .unwrap_or_else(|| "StorageExecutor 请求失败".to_string()),
    )
}

async fn exchange<T, R>(request: T) -> Result<Response<R>, AppError>
where
    T: Serialize,
    R: DeserializeOwned,
{
    #[cfg(unix)]
    {
        let mut stream = tokio::time::timeout(
            STORAGE_EXECUTOR_TIMEOUT,
            tokio::net::UnixStream::connect(socket_path()?),
        )
        .await
        .map_err(|_| AppError::Config("StorageExecutor IPC 连接超时".to_string()))?
        .map_err(|_| AppError::Config("StorageExecutor IPC 不可用".to_string()))?;
        // FIX-12：所有管理请求一律签名发送。签名在**连接前**完成，故密钥缺失或编码
        // 失败不会占用执行面的连接与超时预算。
        let payload = sign_request(&request)?;
        tokio::time::timeout(STORAGE_EXECUTOR_TIMEOUT, stream.write_all(&payload))
            .await
            .map_err(|_| AppError::Config("StorageExecutor IPC 写入超时".to_string()))?
            .map_err(|_| AppError::Config("StorageExecutor IPC 写入失败".to_string()))?;
        let (reader, _) = stream.into_split();
        let reader = BufReader::new(reader);
        let mut reader = reader.take((MAX_STORAGE_RESPONSE_BYTES + 1) as u64);
        let mut line = String::new();
        let size = tokio::time::timeout(STORAGE_EXECUTOR_TIMEOUT, reader.read_line(&mut line))
            .await
            .map_err(|_| AppError::Config("StorageExecutor IPC 读取超时".to_string()))?
            .map_err(|_| AppError::Config("StorageExecutor IPC 读取失败".to_string()))?;
        if size == 0 || size > MAX_STORAGE_RESPONSE_BYTES || !line.ends_with('\n') {
            return Err(AppError::Config("StorageExecutor 响应长度无效".to_string()));
        }
        serde_json::from_str(&line)
            .map_err(|_| AppError::Config("StorageExecutor 响应格式无效".to_string()))
    }
    #[cfg(not(unix))]
    {
        let _ = request;
        Err(AppError::NotImplemented(
            "StorageExecutor IPC requires Unix",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recording_lifetime_is_independent_from_capability() {
        let info: RecordingStateInfo = serde_json::from_value(serde_json::json!({
            "state":"COMPLETED","capabilityExpiresAtMs":300000,"retentionExpiresAtMs":604800000
        }))
        .unwrap();
        assert_eq!(info.capability_expires_at_ms, 300000);
        assert_eq!(info.retention_expires_at_ms, Some(604800000));
        assert!(
            serde_json::from_value::<RecordingStateInfo>(serde_json::json!({
                "state":"COMPLETED","expiresAtMs":300000
            }))
            .is_err()
        );
        let active: RecordingStateInfo = serde_json::from_value(serde_json::json!({
            "state":"OPEN","capabilityExpiresAtMs":300000,"retentionExpiresAtMs":null
        }))
        .unwrap();
        assert!(active.retention_expires_at_ms.is_none());
    }

    #[test]
    fn site_logo_delete_uses_operation_id_not_write_capability() {
        let operation_id = "a9ba3f5d-7636-4e5e-8b6e-917b06e91d0d";
        let request = Request::Delete { operation_id };
        let value = serde_json::to_value(request).expect("serialize request");

        assert_eq!(value["action"], "delete");
        assert_eq!(value["operation_id"], operation_id);
        assert!(value.get("capability").is_none());
    }

    #[test]
    fn site_logo_read_response_decodes_plaintext_field() {
        let response: Response<()> =
            serde_json::from_str(r#"{"ok":true,"plaintextChunkBase64":"bG9nbw==","chunkCount":1}"#)
                .expect("deserialize response");

        assert!(response.ok);
        assert_eq!(response.plaintext_chunk_base64.as_deref(), Some("bG9nbw=="));
        assert_eq!(response.chunk_count, Some(1));
    }
}
