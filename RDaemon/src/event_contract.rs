//! 五库 Outbox/Inbox 与受限 IPC 共用的版本化事件合同。
//!
//! 该模块只描述事件事实和投递元数据，不负责领取、重试或跨库写入。生产者必须先调用
//! `validate`，消费者必须使用 `from_json_slice` 解码；未知字段、未知 schema 版本和敏感
//! payload 都会被拒绝。

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

pub const EVENT_SCHEMA_VERSION: u16 = 1;
pub const MAX_EVENT_ENVELOPE_BYTES: usize = 320 * 1024;
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 256 * 1024;

const MAX_EVENT_TYPE_BYTES: usize = 128;
const MAX_AGGREGATE_TYPE_BYTES: usize = 64;
const MAX_AGGREGATE_ID_BYTES: usize = 128;
const MAX_LEASE_OWNER_BYTES: usize = 128;
const MAX_ERROR_CODE_BYTES: usize = 128;
const MAX_TRACESTATE_BYTES: usize = 512;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EventContractError {
    #[error("事件 JSON 超过大小上限")]
    EnvelopeTooLarge,
    #[error("事件 JSON 格式非法")]
    InvalidJson,
    #[error("事件标识非法")]
    InvalidEventId,
    #[error("操作标识非法")]
    InvalidOperationId,
    #[error("事件类型非法")]
    InvalidEventType,
    #[error("事件 schema 版本不受支持")]
    UnsupportedSchemaVersion,
    #[error("聚合类型非法")]
    InvalidAggregateType,
    #[error("聚合标识非法")]
    InvalidAggregateId,
    #[error("Trace Context 非法")]
    InvalidTraceContext,
    #[error("事件 payload 必须是受限 JSON 对象")]
    InvalidPayload,
    #[error("事件时间非法")]
    InvalidTimestamp,
    #[error("投递状态非法")]
    InvalidDeliveryState,
    #[error("投递租约非法")]
    InvalidLease,
    #[error("投递错误码非法")]
    InvalidErrorCode,
}

/// W3C Trace Context 的事件内表示。字段缺失表示事件没有可继承的上游 Trace。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TraceContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracestate: Option<String>,
}

impl TraceContext {
    pub fn validate(&self) -> Result<(), EventContractError> {
        if let Some(traceparent) = &self.traceparent
            && !is_valid_traceparent(traceparent)
        {
            return Err(EventContractError::InvalidTraceContext);
        }
        if let Some(tracestate) = &self.tracestate
            && (!is_printable_ascii(tracestate, MAX_TRACESTATE_BYTES) || tracestate.is_empty())
        {
            return Err(EventContractError::InvalidTraceContext);
        }
        Ok(())
    }
}

/// 不可变事件事实。字段名与五库 `audit.outbox_event` 一一对应。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelope {
    pub event_id: Uuid,
    pub operation_id: Uuid,
    pub event_type: String,
    pub schema_version: u16,
    pub aggregate_type: String,
    pub aggregate_id: String,
    pub trace_context: TraceContext,
    pub payload: Value,
    pub created_at_ms: i64,
}

impl EventEnvelope {
    /// 从不可信 IPC 字节解码并完成全部边界校验。
    pub fn from_json_slice(input: &[u8]) -> Result<Self, EventContractError> {
        if input.len() > MAX_EVENT_ENVELOPE_BYTES {
            return Err(EventContractError::EnvelopeTooLarge);
        }
        let envelope =
            serde_json::from_slice::<Self>(input).map_err(|_| EventContractError::InvalidJson)?;
        envelope.validate()?;
        Ok(envelope)
    }

    /// 校验后编码为受限 IPC JSON；编码结果不会超过固定信封上限。
    pub fn to_json_vec(&self) -> Result<Vec<u8>, EventContractError> {
        self.validate()?;
        let encoded = serde_json::to_vec(self).map_err(|_| EventContractError::InvalidJson)?;
        if encoded.len() > MAX_EVENT_ENVELOPE_BYTES {
            return Err(EventContractError::EnvelopeTooLarge);
        }
        Ok(encoded)
    }

    pub fn validate(&self) -> Result<(), EventContractError> {
        if self.event_id.is_nil() {
            return Err(EventContractError::InvalidEventId);
        }
        if self.operation_id.is_nil() {
            return Err(EventContractError::InvalidOperationId);
        }
        if !is_safe_token(&self.event_type, MAX_EVENT_TYPE_BYTES) {
            return Err(EventContractError::InvalidEventType);
        }
        if self.schema_version != EVENT_SCHEMA_VERSION {
            return Err(EventContractError::UnsupportedSchemaVersion);
        }
        if !is_safe_token(&self.aggregate_type, MAX_AGGREGATE_TYPE_BYTES) {
            return Err(EventContractError::InvalidAggregateType);
        }
        if !is_safe_token(&self.aggregate_id, MAX_AGGREGATE_ID_BYTES) {
            return Err(EventContractError::InvalidAggregateId);
        }
        self.trace_context.validate()?;
        if self.created_at_ms < 0 {
            return Err(EventContractError::InvalidTimestamp);
        }
        validate_payload(&self.payload)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeliveryStatus {
    Pending,
    Processing,
    Published,
    Retry,
    DeadLetter,
}

impl FromStr for DeliveryStatus {
    type Err = EventContractError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "PENDING" => Ok(Self::Pending),
            "PROCESSING" => Ok(Self::Processing),
            "PUBLISHED" => Ok(Self::Published),
            "RETRY" => Ok(Self::Retry),
            "DEAD_LETTER" => Ok(Self::DeadLetter),
            _ => Err(EventContractError::InvalidDeliveryState),
        }
    }
}

/// PROCESSING 状态专用的有界租约；其他状态禁止携带租约。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeliveryLease {
    pub owner: String,
    pub until_ms: i64,
}

/// Outbox 领取后经 IPC 传输的完整记录。`envelope` 保持不可变，其他字段仅描述投递进度。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OutboxEvent {
    pub envelope: EventEnvelope,
    pub status: DeliveryStatus,
    pub attempt_count: u32,
    pub available_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<DeliveryLease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<String>,
}

impl OutboxEvent {
    pub fn from_json_slice(input: &[u8]) -> Result<Self, EventContractError> {
        if input.len() > MAX_EVENT_ENVELOPE_BYTES {
            return Err(EventContractError::EnvelopeTooLarge);
        }
        let event =
            serde_json::from_slice::<Self>(input).map_err(|_| EventContractError::InvalidJson)?;
        event.validate()?;
        Ok(event)
    }

    pub fn validate(&self) -> Result<(), EventContractError> {
        self.envelope.validate()?;
        if self.available_at_ms < self.envelope.created_at_ms {
            return Err(EventContractError::InvalidTimestamp);
        }
        if let Some(lease) = &self.lease
            && (!is_safe_token(&lease.owner, MAX_LEASE_OWNER_BYTES) || lease.until_ms < 0)
        {
            return Err(EventContractError::InvalidLease);
        }
        if let Some(error_code) = &self.last_error_code
            && !is_safe_token(error_code, MAX_ERROR_CODE_BYTES)
        {
            return Err(EventContractError::InvalidErrorCode);
        }
        if let Some(published_at_ms) = self.published_at_ms
            && published_at_ms < self.envelope.created_at_ms
        {
            return Err(EventContractError::InvalidTimestamp);
        }

        let valid = match self.status {
            DeliveryStatus::Pending => {
                self.attempt_count == 0
                    && self.lease.is_none()
                    && self.published_at_ms.is_none()
                    && self.last_error_code.is_none()
            }
            DeliveryStatus::Processing => {
                self.attempt_count > 0
                    && self.lease.is_some()
                    && self.published_at_ms.is_none()
                    && self.last_error_code.is_none()
            }
            DeliveryStatus::Published => {
                self.attempt_count > 0
                    && self.lease.is_none()
                    && self.published_at_ms.is_some()
                    && self.last_error_code.is_none()
            }
            DeliveryStatus::Retry | DeliveryStatus::DeadLetter => {
                self.attempt_count > 0
                    && self.lease.is_none()
                    && self.published_at_ms.is_none()
                    && self.last_error_code.is_some()
            }
        };
        if !valid {
            return Err(EventContractError::InvalidDeliveryState);
        }
        Ok(())
    }
}

/// `sqlx` 读取 `audit.outbox_event` 时使用的平面映射；转换后才能进入 IPC。
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OutboxEventRecord {
    pub event_id: Uuid,
    pub operation_id: Uuid,
    pub event_type: String,
    pub schema_version: i16,
    pub aggregate_type: String,
    pub aggregate_id: String,
    pub traceparent: Option<String>,
    pub tracestate: Option<String>,
    pub payload: Value,
    pub status: String,
    pub attempt_count: i32,
    pub available_at_ms: i64,
    pub lease_owner: Option<String>,
    pub lease_until_ms: Option<i64>,
    pub created_at_ms: i64,
    pub published_at_ms: Option<i64>,
    pub last_error_code: Option<String>,
}

impl TryFrom<OutboxEventRecord> for OutboxEvent {
    type Error = EventContractError;

    fn try_from(record: OutboxEventRecord) -> Result<Self, Self::Error> {
        let schema_version = u16::try_from(record.schema_version)
            .map_err(|_| EventContractError::UnsupportedSchemaVersion)?;
        let attempt_count = u32::try_from(record.attempt_count)
            .map_err(|_| EventContractError::InvalidDeliveryState)?;
        let lease = match (record.lease_owner, record.lease_until_ms) {
            (Some(owner), Some(until_ms)) => Some(DeliveryLease { owner, until_ms }),
            (None, None) => None,
            _ => return Err(EventContractError::InvalidLease),
        };
        let event = Self {
            envelope: EventEnvelope {
                event_id: record.event_id,
                operation_id: record.operation_id,
                event_type: record.event_type,
                schema_version,
                aggregate_type: record.aggregate_type,
                aggregate_id: record.aggregate_id,
                trace_context: TraceContext {
                    traceparent: record.traceparent,
                    tracestate: record.tracestate,
                },
                payload: record.payload,
                created_at_ms: record.created_at_ms,
            },
            status: record.status.parse()?,
            attempt_count,
            available_at_ms: record.available_at_ms,
            lease,
            published_at_ms: record.published_at_ms,
            last_error_code: record.last_error_code,
        };
        event.validate()?;
        Ok(event)
    }
}

fn is_safe_token(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn is_printable_ascii(value: &str, max_bytes: usize) -> bool {
    value.len() <= max_bytes && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn is_valid_traceparent(value: &str) -> bool {
    if value.len() != 55 || !value.is_ascii() {
        return false;
    }
    let bytes = value.as_bytes();
    if &bytes[0..3] != b"00-" || bytes[35] != b'-' || bytes[52] != b'-' {
        return false;
    }
    let trace_id = &value[3..35];
    let parent_id = &value[36..52];
    value.bytes().enumerate().all(|(index, byte)| {
        matches!(index, 2 | 35 | 52) || byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
    }) && trace_id != "00000000000000000000000000000000"
        && parent_id != "0000000000000000"
}

fn validate_payload(payload: &Value) -> Result<(), EventContractError> {
    if !payload.is_object() || contains_sensitive_key(payload) {
        return Err(EventContractError::InvalidPayload);
    }
    let encoded = serde_json::to_vec(payload).map_err(|_| EventContractError::InvalidPayload)?;
    if encoded.len() > MAX_EVENT_PAYLOAD_BYTES {
        return Err(EventContractError::InvalidPayload);
    }
    Ok(())
}

fn contains_sensitive_key(value: &Value) -> bool {
    match value {
        Value::Object(object) => object
            .iter()
            .any(|(key, child)| is_sensitive_key(key) || contains_sensitive_key(child)),
        Value::Array(values) => values.iter().any(contains_sensitive_key),
        _ => false,
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase().replace(['_', '-'], "");
    matches!(
        normalized.as_str(),
        "password"
            | "session"
            | "ticket"
            | "nonce"
            | "jwe"
            | "dek"
            | "privatekey"
            | "community"
            | "passphrase"
            | "authorization"
            | "cookie"
            | "secret"
            | "token"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn envelope() -> EventEnvelope {
        EventEnvelope {
            event_id: Uuid::parse_str("9e7ec392-29e6-442d-b435-948b5cd3bd47").unwrap(),
            operation_id: Uuid::parse_str("542f59a0-d4f9-4cbc-aa93-e5b2c0c03ad1").unwrap(),
            event_type: "snmp.device.deleted".to_string(),
            schema_version: EVENT_SCHEMA_VERSION,
            aggregate_type: "device".to_string(),
            aggregate_id: "device-01".to_string(),
            trace_context: TraceContext {
                traceparent: Some(
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
                ),
                tracestate: Some("vendor=value".to_string()),
            },
            payload: json!({"device_id": "device-01", "revision": 7}),
            created_at_ms: 1_787_225_600_000,
        }
    }

    #[test]
    fn event_envelope_round_trips_after_validation() {
        let original = envelope();
        let encoded = original.to_json_vec().unwrap();
        let decoded = EventEnvelope::from_json_slice(&encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn event_envelope_rejects_unknown_fields_and_versions() {
        let mut value = serde_json::to_value(envelope()).unwrap();
        value["unexpected"] = json!(true);
        assert_eq!(
            EventEnvelope::from_json_slice(&serde_json::to_vec(&value).unwrap()),
            Err(EventContractError::InvalidJson)
        );

        let mut unsupported = envelope();
        unsupported.schema_version = EVENT_SCHEMA_VERSION + 1;
        assert_eq!(
            unsupported.validate(),
            Err(EventContractError::UnsupportedSchemaVersion)
        );
    }

    #[test]
    fn event_envelope_rejects_invalid_trace_context() {
        let mut invalid = envelope();
        invalid.trace_context.traceparent =
            Some("00-00000000000000000000000000000000-0000000000000000-01".to_string());
        assert_eq!(
            invalid.validate(),
            Err(EventContractError::InvalidTraceContext)
        );
    }

    #[test]
    fn event_envelope_rejects_nested_sensitive_payload_keys() {
        let mut invalid = envelope();
        invalid.payload = json!({"device": {"private_key": "not-allowed"}});
        assert_eq!(invalid.validate(), Err(EventContractError::InvalidPayload));
    }

    #[test]
    fn outbox_event_requires_state_specific_delivery_metadata() {
        let invalid = OutboxEvent {
            envelope: envelope(),
            status: DeliveryStatus::Processing,
            attempt_count: 1,
            available_at_ms: 1_787_225_600_000,
            lease: None,
            published_at_ms: None,
            last_error_code: None,
        };
        assert_eq!(
            invalid.validate(),
            Err(EventContractError::InvalidDeliveryState)
        );
    }

    #[test]
    fn database_record_maps_to_valid_outbox_event() {
        let event = envelope();
        let record = OutboxEventRecord {
            event_id: event.event_id,
            operation_id: event.operation_id,
            event_type: event.event_type.clone(),
            schema_version: EVENT_SCHEMA_VERSION as i16,
            aggregate_type: event.aggregate_type.clone(),
            aggregate_id: event.aggregate_id.clone(),
            traceparent: event.trace_context.traceparent.clone(),
            tracestate: event.trace_context.tracestate.clone(),
            payload: event.payload.clone(),
            status: "PROCESSING".to_string(),
            attempt_count: 1,
            available_at_ms: event.created_at_ms,
            lease_owner: Some("device-manage-worker-01".to_string()),
            lease_until_ms: Some(event.created_at_ms + 30_000),
            created_at_ms: event.created_at_ms,
            published_at_ms: None,
            last_error_code: None,
        };
        let mapped = OutboxEvent::try_from(record).unwrap();
        assert_eq!(mapped.envelope, event);
        assert_eq!(mapped.status, DeliveryStatus::Processing);
    }

    #[test]
    fn database_record_rejects_half_lease() {
        let event = envelope();
        let record = OutboxEventRecord {
            event_id: event.event_id,
            operation_id: event.operation_id,
            event_type: event.event_type,
            schema_version: EVENT_SCHEMA_VERSION as i16,
            aggregate_type: event.aggregate_type,
            aggregate_id: event.aggregate_id,
            traceparent: event.trace_context.traceparent,
            tracestate: event.trace_context.tracestate,
            payload: event.payload,
            status: "PROCESSING".to_string(),
            attempt_count: 1,
            available_at_ms: event.created_at_ms,
            lease_owner: Some("worker-01".to_string()),
            lease_until_ms: None,
            created_at_ms: event.created_at_ms,
            published_at_ms: None,
            last_error_code: None,
        };
        assert_eq!(
            OutboxEvent::try_from(record),
            Err(EventContractError::InvalidLease)
        );
    }
}
