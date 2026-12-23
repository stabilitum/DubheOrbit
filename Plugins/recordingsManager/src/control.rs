//! 管理接口的共享类型；不持久化 capability、DEK 或完整请求。

use std::collections::HashMap;

use anyhow::{bail, ensure};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlRequest {
    Heartbeat,
    SourceChunk {
        job: Uuid,
        lease: Uuid,
        chunk: u64,
    },
    ParserState {
        job: Uuid,
        lease: Uuid,
    },
    ParserProgress {
        job: Uuid,
        lease: Uuid,
        complete: bool,
    },
    ConsumerProgress {
        job: Uuid,
        lease: Uuid,
        chunk: u64,
        frame: u64,
    },
    TapProgress {
        session: Uuid,
        epoch: Uuid,
        next_chunk: u64,
        next_frame: u64,
        connected: bool,
    },
    AuditIndex {
        job: Uuid,
        lease: Uuid,
        object: Uuid,
        entries: Vec<super::audit::AuditIndexEntry>,
    },
    EncoderFailed {
        job: Uuid,
        lease: Uuid,
    },
    Release {
        job: Uuid,
        lease: Uuid,
    },
    Version {
        version: u16,
        request: Box<ControlRequest>,
    },
    SourceGrant {
        job: Uuid,
        lease: Uuid,
    },
    DerivedGrant {
        job: Uuid,
        lease: Uuid,
        object: Uuid,
    },
    MediaProgress {
        job: Uuid,
        lease: Uuid,
        complete: bool,
    },
    Objects {
        job: Uuid,
        lease: Uuid,
        kind: String,
        sequence: u64,
    },
    Claim {
        kind: String,
    },
    Renew {
        job: Uuid,
        lease: Uuid,
    },
    Progress {
        job: Uuid,
        lease: Uuid,
        chunk: u64,
        frame: u64,
    },
    SelectEncoder {
        job: Uuid,
        lease: Uuid,
        encoder: String,
    },
    Allocate {
        job: Uuid,
        lease: Uuid,
        kind: String,
        sequence: u64,
        first_frame: u64,
        end_frame_exclusive: u64,
        start_ms: u64,
        duration_ms: u64,
    },
    Commit {
        job: Uuid,
        lease: Uuid,
        object: Uuid,
    },
    Finish {
        job: Uuid,
        lease: Uuid,
        error_code: Option<String>,
    },
}

impl ControlRequest {
    /// 仅返回固定动作名用于诊断，不序列化正文、租约或 capability。
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::Heartbeat => "heartbeat",
            Self::SourceChunk { .. } => "source_chunk",
            Self::ParserState { .. } => "parser_state",
            Self::ParserProgress { .. } => "parser_progress",
            Self::ConsumerProgress { .. } => "consumer_progress",
            Self::TapProgress { .. } => "tap_progress",
            Self::AuditIndex { .. } => "audit_index",
            Self::EncoderFailed { .. } => "encoder_failed",
            Self::Release { .. } => "release",
            Self::Version { request, .. } => match request.as_ref() {
                Self::Version { .. } => "version_invalid",
                request => request.action_name(),
            },
            Self::SourceGrant { .. } => "source_grant",
            Self::DerivedGrant { .. } => "derived_grant",
            Self::MediaProgress { .. } => "media_progress",
            Self::Objects { .. } => "objects",
            Self::Claim { .. } => "claim",
            Self::Renew { .. } => "renew",
            Self::Progress { .. } => "progress",
            Self::SelectEncoder { .. } => "select_encoder",
            Self::Allocate { .. } => "allocate",
            Self::Commit { .. } => "commit",
            Self::Finish { .. } => "finish",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControlReply {
    pub ok: bool,
    pub request_id: String,
    pub error: Option<String>,
    pub data: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimedJob {
    pub kind: String,
    pub job: Uuid,
    pub lease: Uuid,
    pub generation: Uuid,
    pub protocol: String,
    pub session: Uuid,
    pub source_started_at_ms: i64,
    pub encoder: Option<super::media::Encoder>,
    pub raw_capability: String,
    pub chunk_count: u64,
    pub source_expires_at_ms: i64,
    pub next_raw_chunk: u64,
    pub next_frame: u64,
    pub target_ms: u64,
    pub generated_ms: u64,
    pub source_finished: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommittedObject {
    pub id: Uuid,
    pub kind: String,
    pub sequence: u64,
    pub end_frame: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Allocation {
    pub object: Uuid,
    pub capability: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    request_id: String,
    nonce: String,
    iat: i64,
    exp: i64,
    signature: String,
    request: ControlRequest,
}

/// 验签先于 nonce 写入。返回值供路由记录 request ID，禁止记录请求正文。
pub fn verify(
    bytes: &[u8],
    secret: &str,
    now: i64,
    nonces: &mut HashMap<String, i64>,
) -> anyhow::Result<(String, ControlRequest)> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= 16384 && secret.len() >= 32,
        "管理请求无效"
    );
    let envelope: Envelope = serde_json::from_slice(bytes)?;
    ensure!(
        Uuid::parse_str(&envelope.request_id).is_ok()
            && envelope.nonce.len() >= 16
            && envelope.nonce.len() <= 128
            && envelope.exp > now
            && envelope.iat <= now.saturating_add(30)
            && envelope.exp > envelope.iat
            && envelope.exp.saturating_sub(envelope.iat) <= 30,
        "管理请求时间或编号无效"
    );
    let mut unsigned = serde_json::to_value(&envelope)?;
    unsigned
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("信封无效"))?
        .remove("signature");
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())?;
    mac.update(&serde_json::to_vec(&unsigned)?);
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&envelope.signature)?;
    mac.verify_slice(&signature)
        .map_err(|_| anyhow::anyhow!("管理签名无效"))?;
    nonces.retain(|_, expiry| *expiry > now);
    ensure!(nonces.len() < 4096, "管理请求过多");
    if nonces.insert(envelope.nonce, envelope.exp).is_some() {
        bail!("管理请求重放");
    }
    Ok((envelope.request_id, envelope.request))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_nonce_and_expiry_are_fail_closed() {
        let secret = "a".repeat(48);
        let bytes = crate::ipc_signing::sign_envelope(
            &secret,
            &ControlRequest::Claim {
                kind: "PARSE".into(),
            },
        )
        .unwrap();
        let mut nonces = HashMap::new();
        let now = crate::ipc_signing::now_seconds();
        assert!(verify(&bytes, &"b".repeat(48), now, &mut nonces).is_err());
        assert!(verify(&bytes, &secret, now, &mut nonces).is_ok());
        assert!(verify(&bytes, &secret, now, &mut nonces).is_err());
        assert!(verify(&bytes, &secret, now + 31, &mut HashMap::new()).is_err());
    }
}
