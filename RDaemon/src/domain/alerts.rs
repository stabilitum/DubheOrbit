use serde::{Deserialize, Serialize};

/// 仅供进程内定位已提交的投影；消息本身没有正文，不能作为读取授权。
#[derive(Debug, Clone)]
pub struct AlertChange {
    pub tenant_id: uuid::Uuid,
    pub id: String,
}

/// Persisted alert row projection. Mirrors the `alerts` table and the frontend `AlertEventItem`.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct AlertRecord {
    pub id: String,
    pub event_time: i64,
    pub level: String,
    pub source_type: String,
    pub source_name: String,
    pub event_type: String,
    pub content: String,
    pub username: Option<String>,
    pub ip: Option<String>,
    pub related_resource: Option<String>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub profile_id: Option<String>,
    pub oid_name: Option<String>,
    pub oid: Option<String>,
    pub formatted_value: Option<String>,
    pub repeat_count: i32,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub status: String,
    pub detail_text: Option<String>,
    pub raw_payload_json: Option<String>,
    pub raw_oid_json: Option<String>,
}

/// Single alert event view, camelCase to match the frontend `AlertEventItem`. Optional string
/// columns collapse to empty strings for the always-present fields (username/ip) and stay optional
/// for the genuinely optional ones.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertEventView {
    pub id: String,
    pub event_time: i64,
    pub level: String,
    pub source_type: String,
    pub source_name: String,
    pub event_type: String,
    pub content: String,
    pub username: String,
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted_value: Option<String>,
    pub repeat_count: i32,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_payload_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_oid_json: Option<String>,
}

impl From<AlertRecord> for AlertEventView {
    fn from(record: AlertRecord) -> Self {
        Self {
            id: record.id,
            event_time: record.event_time,
            level: record.level,
            source_type: record.source_type,
            source_name: record.source_name,
            event_type: record.event_type,
            content: record.content,
            username: record.username.unwrap_or_default(),
            ip: record.ip.unwrap_or_default(),
            related_resource: record.related_resource,
            device_id: record.device_id,
            device_name: record.device_name,
            profile_id: record.profile_id,
            oid_name: record.oid_name,
            oid: record.oid,
            formatted_value: record.formatted_value,
            repeat_count: record.repeat_count,
            first_seen_at: record.first_seen_at,
            last_seen_at: record.last_seen_at,
            status: record.status,
            detail_text: record.detail_text,
            raw_payload_json: record.raw_payload_json,
            raw_oid_json: record.raw_oid_json,
        }
    }
}

/// Paged alert-records response, mirroring the frontend `GetAlertRecordsResponse` payload.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRecordPageView {
    pub list: Vec<AlertEventView>,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
}

/// Raw, unvalidated alert-records query parameters from the admin API. The service clamps paging
/// and normalizes filters. All fields optional; None means no constraint.
#[derive(Debug, Default, Clone)]
pub struct AlertRecordQueryParams<'a> {
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub keyword: Option<&'a str>,
    pub level: Option<&'a str>,
    pub event_type: Option<&'a str>,
    pub start_time: Option<i64>,
    pub end_time: Option<i64>,
}
