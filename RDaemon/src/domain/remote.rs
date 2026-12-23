use serde::{Deserialize, Serialize};

/// Remote session lifecycle states, mirroring the frontend `RemoteSessionStatePayload.state`.
pub const STATE_CREATED: &str = "CREATED";
pub const STATE_CONNECTING: &str = "CONNECTING";
// Unix 隧道建立后才会进入 ACTIVE。
#[cfg_attr(not(unix), allow(dead_code))]
pub const STATE_ACTIVE: &str = "ACTIVE";
pub const STATE_CLOSED: &str = "CLOSED";
pub const STATE_FAILED: &str = "FAILED";

pub const RECORDING_STATE_STARTING: &str = "STARTING";
pub const RECORDING_STATE_RECORDING: &str = "RECORDING";
pub const RECORDING_STATE_PENDING_REPLICATION: &str = "PENDING_REPLICATION";
pub const RECORDING_STATE_COMPLETED: &str = "COMPLETED";
pub const RECORDING_STATE_FAILED: &str = "FAILED";

/// Open-session request, mirroring the frontend `requestConnectionApi` body. `authorization_token`
/// is the dialog op-token proving interactive authorization for `remote.session.open:<deviceId>`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoteSessionOpenRequest {
    pub device_id: String,
    #[serde(default)]
    pub protocol: Option<String>,
    // Viewport hints are accepted here for frontend contract compatibility, but the authoritative
    // width/height/dpi are taken from the WebSocket hello frame at tunnel time, not at session
    // open. Accepted-and-ignored so deny_unknown_fields does not reject the request body.
    #[serde(default)]
    #[allow(dead_code)]
    pub width: Option<i32>,
    #[serde(default)]
    #[allow(dead_code)]
    pub height: Option<i32>,
    #[serde(default)]
    #[allow(dead_code)]
    pub dpi: Option<i32>,
    #[serde(default)]
    pub authorization_token: Option<String>,
}

/// Non-sensitive device summary in the open-session response.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDeviceSummaryView {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: i32,
}

/// Open-session response, mirroring the frontend `RemoteSessionOpenResponse`. `connection_token`
/// is the one-time raw token returned exactly once for the WebSocket hello frame.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteSessionOpenView {
    pub session_id: String,
    pub expires_at: String,
    pub protocol: String,
    /// 浏览器只能使用该固定同源 WebSocket 路径；不得自行传入 Gateway 地址或目标设备。
    pub transport: String,
    pub websocket_path: String,
    /// 会话创建时的文件浏览能力快照；每次文件操作仍须复验。
    pub file_browser: bool,
    pub device: RemoteDeviceSummaryView,
    pub connection_token: String,
    pub connection_token_expires_at: String,
}

/// Remote session state view, mirroring the frontend `RemoteSessionStatePayload`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteSessionStateView {
    pub session_id: String,
    pub user_id: String,
    pub device_id: String,
    pub protocol: String,
    pub state: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub connected_at: Option<String>,
    pub activated_at: Option<String>,
    pub closed_at: Option<String>,
    pub close_reason: Option<String>,
}

/// Persisted remote session projection.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RemoteSessionRecord {
    pub session_id: String,
    pub main_session_id: String,
    pub user_id: String,
    pub device_id: String,
    pub protocol: String,
    pub state: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub connected_at: Option<i64>,
    pub activated_at: Option<i64>,
    pub closed_at: Option<i64>,
    pub close_reason: Option<String>,
}

/// 录像列表与回放授权使用的非敏感投影，不查询存储密钥。
#[derive(Debug, Clone, Deserialize, sqlx::FromRow)]
pub struct RemoteRecordingRecord {
    pub recording_id: String,
    pub session_id: String,
    pub device_id: String,
    pub protocol: String,
    pub state: String,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub failure_reason: Option<String>,
    pub username: String,
    pub device_name: String,
    pub device_address: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteRecordingView {
    pub recording_id: String,
    pub session_id: String,
    pub device_id: String,
    pub protocol: String,
    pub state: String,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub failure_reason: Option<String>,
    pub playback_available: bool,
    pub username: String,
    pub device_name: String,
    pub device_address: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordingPlaybackOpenRequest {
    #[serde(default)]
    pub authorization_token: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingPlaybackOpenView {
    pub recording_id: String,
    pub playback_token: String,
    pub playback_token_expires_at: String,
}

/// 录像筛选在所属用户范围内执行，再限制返回条数；时间为 Unix 毫秒。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordingListQuery {
    pub keyword: Option<String>,
    pub started_after: Option<i64>,
    pub started_before: Option<i64>,
    pub page: Option<u32>,
    pub page_size: Option<u16>,
}

/// 不带分页参数时保留旧客户端的数组响应。
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum RecordingListView {
    Legacy(Vec<RemoteRecordingView>),
    Page {
        list: Vec<RemoteRecordingView>,
        total: i64,
    },
}
