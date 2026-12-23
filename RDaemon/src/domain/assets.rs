use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupChange {
    pub department_id: Option<String>,
    pub parent_group_id: Option<uuid::Uuid>,
    pub action: String,
    #[serde(alias = "groupId")]
    pub name: String,
    pub target: Option<String>,
    pub cidrs: Option<Vec<String>>,
    pub auto_assign: Option<bool>,
    pub description: Option<String>,
    pub add: Option<Vec<String>>,
    pub remove: Option<Vec<String>>,
    pub op_token: String,
}

// ---- Credentials -----------------------------------------------------------------------------

/// Credential list/option view. Never carries secret material (password/private key); the
/// frontend only sees non-sensitive metadata plus `username`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialOptionView {
    pub id: String,
    pub category: String,
    pub protocol: String,
    pub auth_type: String,
    /// Duplicate of `auth_type` under the frontend's `type` field name.
    #[serde(rename = "type")]
    pub type_field: String,
    pub name: String,
    pub description: String,
    pub username: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CredentialScope {
    Accounts,
    Templates,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialListQuery {
    pub keyword: Option<String>,
    pub category: Option<String>,
    pub protocol: Option<String>,
    pub scope: Option<CredentialScope>,
    pub page: Option<u32>,
    pub page_size: Option<u16>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum CredentialList {
    Options(Vec<CredentialOptionView>),
    Page {
        items: Vec<CredentialOptionView>,
        total: i64,
    },
}

/// Credential create request, mirroring the frontend `CreateCredentialRequest`. Secret fields are
/// optional so a credential may carry only a password, only a private key, or neither yet.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialCreateRequest {
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub auth_type: Option<String>,
    #[serde(rename = "type")]
    pub type_field: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    pub op_token: String,
}

/// Credential update request, mirroring the frontend `UpdateCredentialRequest`. Absent secret
/// fields mean "leave the stored secret unchanged"; an empty string clears it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialUpdateRequest {
    pub id: String,
    #[serde(default)]
    pub additional_ids: Vec<String>,
    pub category: Option<String>,
    pub protocol: Option<String>,
    pub auth_type: Option<String>,
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    pub op_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialDeleteRequest {
    pub op_token: String,
    #[serde(default)]
    pub additional_ids: Vec<String>,
}

/// Non-sensitive credential row projection. Encrypted columns are intentionally excluded from the
/// query so secret material never leaves the repository layer for list/detail reads.
#[derive(Debug, Clone, Deserialize, sqlx::FromRow)]
pub struct CredentialRowRecord {
    pub id: String,
    pub category: String,
    pub protocol: String,
    pub auth_type: String,
    pub name: String,
    pub description: Option<String>,
    pub username: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl CredentialRowRecord {
    pub fn into_view(self) -> CredentialOptionView {
        CredentialOptionView {
            id: self.id,
            category: self.category,
            protocol: self.protocol,
            type_field: self.auth_type.clone(),
            auth_type: self.auth_type,
            name: self.name,
            description: self.description.unwrap_or_default(),
            username: self.username,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

// ---- Nodes -----------------------------------------------------------------------------------

/// Node view, mirroring the frontend `BackendNode`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeView {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub type_field: String,
    pub status: String,
    pub host: String,
    pub port: i32,
    pub location: String,
    pub cpu_usage: i32,
    pub mem_usage: i32,
    pub uptime: i32,
    pub last_heartbeat: String,
    pub description: String,
    pub use_relay: bool,
    pub relay_node_id: String,
}

/// Node create/update request, mirroring the frontend `NodeFormData`. `op_token` is optional in
/// the create path (the frontend omits it) and required on update; the handler enforces it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeSaveRequest {
    pub name: String,
    #[serde(rename = "type")]
    pub type_field: String,
    pub host: String,
    pub port: i32,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub use_relay: bool,
    #[serde(default)]
    pub relay_node_id: Option<String>,
    #[serde(default)]
    pub op_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum NodeUpdateRequest {
    Full(NodeSaveRequest),
    Metadata(NodeMetadataPatch),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeMetadataPatch {
    pub location: Option<String>,
    pub description: Option<String>,
    pub op_token: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct NodeRowRecord {
    pub id: String,
    pub name: String,
    #[sqlx(rename = "type")]
    pub type_field: String,
    pub status: String,
    pub host: String,
    pub port: i32,
    pub location: Option<String>,
    pub cpu_usage: i32,
    pub mem_usage: i32,
    pub uptime: i32,
    pub last_heartbeat_at: Option<i64>,
    pub description: Option<String>,
    pub use_relay: Option<bool>,
    pub relay_node_id: Option<String>,
}

impl NodeRowRecord {
    pub fn into_view(self) -> NodeView {
        NodeView {
            id: self.id,
            name: self.name,
            type_field: self.type_field,
            status: self.status,
            host: self.host,
            port: self.port,
            location: self.location.unwrap_or_default(),
            cpu_usage: self.cpu_usage,
            mem_usage: self.mem_usage,
            uptime: self.uptime,
            last_heartbeat: self
                .last_heartbeat_at
                .map(|value| value.to_string())
                .unwrap_or_default(),
            description: self.description.unwrap_or_default(),
            use_relay: self.use_relay.unwrap_or(false),
            relay_node_id: self.relay_node_id.unwrap_or_default(),
        }
    }
}

// ---- Devices ---------------------------------------------------------------------------------

/// Device view, mirroring the frontend `DeviceNode`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceView {
    pub edit_revision: String,
    pub layout: Option<DeviceLayout>,
    pub department_id: String,
    pub ownership_version: i64,
    pub owner_id: Option<String>,
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub type_field: String,
    pub status: String,
    pub probe_config: crate::device_probe::ProbeConfig,
    pub status_source: String,
    pub status_reason: String,
    pub status_checked_at: Option<i64>,
    pub ip: String,
    pub ssh_port: Option<i32>,
    pub ssh_username: String,
    pub credential_id: String,
    pub auth_type: String,
    pub protocol: String,
    pub rdp_validate_certificate: bool,
    /// Normalized SSH host-key SHA-256 fingerprint pinned for this device (empty when none pinned).
    /// Surfaced so the console can display the trusted key; it is not secret.
    pub ssh_host_key_fingerprint: String,
    /// 同一 host key 的 known_hosts 形态（`<algo> <base64>`，空表示未登记）。guacd 传输需要它，
    /// 摘要无法反推公钥，故两者并存。同样不是机密，可在控制台展示。
    pub ssh_host_key_line: String,
    pub capabilities: Vec<String>,
    pub last_seen: String,
    pub description: String,
    pub address: String,
    pub group_id: String,
    pub group_name: String,
    pub node_id: String,
    pub node_name: String,
    pub node_location: String,
}

/// Device create/update request, mirroring the frontend `AddDeviceRequest`/`UpdateDeviceRequest`.
/// An absent/blank `id` means create; a present `id` means update.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceSaveRequest {
    #[serde(default)]
    pub assign_to_self: bool,
    pub expected_revision: Option<String>,
    pub system_type: Option<String>,
    pub layout: Option<DeviceLayout>,
    #[serde(default)]
    pub owner_id: Option<String>,
    pub department_id: Option<String>,
    #[serde(default)]
    pub co_owner_ids: Vec<String>,
    #[serde(default)]
    pub probe_config: crate::device_probe::ProbeConfig,
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(rename = "type")]
    pub type_field: String,
    pub address: String,
    pub protocol: String,
    #[serde(default = "default_device_group", alias = "groupId")]
    pub group_name: String,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub ssh_port: Option<i32>,
    #[serde(default)]
    pub ssh_username: Option<String>,
    /// 内联密码加密写入凭据表，并由设备绑定；编辑时空值保留已有绑定。
    #[serde(default)]
    pub ssh_password: Option<String>,
    pub auth_type: String,
    #[serde(default)]
    pub credential_id: Option<String>,
    #[serde(default)]
    pub rdp_validate_certificate: Option<bool>,
    /// 可选的 SSH host-key 指纹展示元数据。Gateway 的实际连接校验使用下方 known_hosts 公钥行。
    #[serde(default)]
    pub ssh_host_key_fingerprint: Option<String>,
    /// 同一 host key 的 OpenSSH known_hosts 行（`<algo> <base64>`，可粘贴带 host 前缀的完整行）。
    /// 服务端规范化并校验；空/缺失表示未登记。Gateway 将其下发给 guacd 校验主机身份。
    #[serde(default)]
    pub ssh_host_key_line: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub op_token: String,
}

/// 批量改分组或删除；删除还需要有效的内置管理员角色。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceBatchRequest {
    #[serde(alias = "groupId")]
    pub group_name: Option<String>,
    pub ids: Vec<String>,
    pub action: String,
    pub op_token: String,
}

/// Device batch result, mirroring the frontend `BatchResult`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceBatchResultView {
    pub action: String,
    pub success: i64,
    pub fail: i64,
    pub timeout: i64,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceListQuery {
    pub page: Option<u32>,
    pub page_size: Option<u16>,
    pub keyword: Option<String>,
    pub location: Option<String>,
    pub device_type: Option<String>,
    pub status: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicePage {
    pub can_batch_delete: bool,
    pub items: Vec<DeviceView>,
    pub total: i64,
}

#[derive(Debug, Clone, Deserialize, sqlx::FromRow)]
pub struct DeviceRowRecord {
    pub layout_json: Option<String>,
    pub department_id: String,
    pub ownership_version: i64,
    pub owner_id: Option<String>,
    pub id: String,
    pub name: String,
    #[sqlx(rename = "type")]
    #[serde(rename = "type")]
    pub type_field: String,
    pub status: String,
    pub probe_config: String,
    pub status_source: String,
    pub status_reason: String,
    pub status_checked_at: Option<i64>,
    pub ip: Option<String>,
    pub ssh_port: Option<i32>,
    pub ssh_username: Option<String>,
    pub credential_id: Option<String>,
    pub auth_type: Option<String>,
    pub protocol: Option<String>,
    pub rdp_validate_certificate: Option<bool>,
    pub ssh_host_key_fingerprint: Option<String>,
    /// 同一 host key 的 OpenSSH known_hosts 形态（`<algo> <base64>`），由 Gateway 下发给 guacd。
    pub ssh_host_key_line: Option<String>,
    pub capabilities_json: Option<String>,
    pub last_seen_at: Option<i64>,
    pub description: Option<String>,
    pub address: Option<String>,
    pub group_id: String,
    pub group_name: String,
    pub node_id: Option<String>,
    pub node_name: Option<String>,
    pub node_location: Option<String>,
}

impl DeviceRowRecord {
    /// 配置变化使已打开的编辑表单失效；探测状态与最后在线时间不参与比较。
    pub fn edit_revision(&self) -> String {
        use sha2::{Digest, Sha256};
        let snapshot = serde_json::json!([
            self.id,
            self.name,
            self.type_field,
            self.ip,
            self.address,
            self.ssh_port,
            self.ssh_username,
            self.credential_id,
            self.auth_type,
            self.protocol,
            self.rdp_validate_certificate,
            self.ssh_host_key_fingerprint,
            self.ssh_host_key_line,
            self.description,
            self.group_name,
            self.department_id,
            self.owner_id,
            self.ownership_version,
            self.node_id,
            self.probe_config,
            self.layout_json
        ]);
        format!("{:x}", Sha256::digest(snapshot.to_string()))
    }

    pub fn into_view(self) -> DeviceView {
        let capabilities = self
            .capabilities_json
            .as_deref()
            .and_then(|json| serde_json::from_str::<Vec<String>>(json).ok())
            .unwrap_or_default();
        DeviceView {
            edit_revision: self.edit_revision(),
            layout: self
                .layout_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok()),
            department_id: self.department_id,
            ownership_version: self.ownership_version,
            owner_id: self.owner_id,
            id: self.id,
            name: self.name,
            type_field: self.type_field,
            status: self.status,
            probe_config: serde_json::from_str(&self.probe_config).unwrap_or(
                crate::device_probe::ProbeConfig {
                    tcp: false,
                    http: false,
                    ..Default::default()
                },
            ),
            status_source: self.status_source,
            status_reason: self.status_reason,
            status_checked_at: self.status_checked_at,
            ip: self.ip.unwrap_or_default(),
            ssh_port: self.ssh_port,
            ssh_username: self.ssh_username.unwrap_or_default(),
            credential_id: self.credential_id.unwrap_or_default(),
            auth_type: self.auth_type.unwrap_or_default(),
            protocol: self.protocol.unwrap_or_default(),
            rdp_validate_certificate: self.rdp_validate_certificate.unwrap_or(true),
            ssh_host_key_fingerprint: self.ssh_host_key_fingerprint.unwrap_or_default(),
            ssh_host_key_line: self.ssh_host_key_line.unwrap_or_default(),
            capabilities,
            last_seen: self
                .last_seen_at
                .map(|value| value.to_string())
                .unwrap_or_default(),
            description: self.description.unwrap_or_default(),
            address: self.address.unwrap_or_default(),
            group_id: self.group_id,
            group_name: self.group_name,
            node_id: self.node_id.unwrap_or_default(),
            node_name: self.node_name.unwrap_or_default(),
            node_location: self.node_location.unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMethod {
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub options: std::collections::BTreeMap<String, String>,
    pub protocol: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceLayout {
    pub methods: Vec<DeviceMethod>,
    pub accounts: Vec<String>,
}

impl DeviceLayout {
    pub fn validate(&self, preferred: &str) -> Result<(), crate::error::AppError> {
        use std::collections::HashSet;
        let mut methods = HashSet::new();
        let mut accounts = HashSet::new();
        if self.methods.is_empty()
            || self.methods.len() > 9
            || self.accounts.len() > 64
            || self.methods.iter().any(|m| {
                m.port == 0
                    || !crate::database_catalog::valid_options(&m.protocol, &m.options)
                    || (crate::database_catalog::network_profile(&m.protocol).is_none()
                        && !matches!(
                            m.protocol.as_str(),
                            "ssh"
                                | "rdp"
                                | "telnet"
                                | "vnc"
                                | "ftp"
                                | "sftp"
                                | "smb"
                                | "nfs"
                                | "winrm"
                        ))
                    || !methods.insert(m.protocol.as_str())
            })
            || !methods.contains(preferred)
            || self
                .accounts
                .iter()
                .any(|id| id.is_empty() || id.len() > 64 || !accounts.insert(id))
        {
            return Err(crate::error::AppError::BadRequest(
                "连接方式、默认协议或账户列表无效".into(),
            ));
        }
        Ok(())
    }
}

fn default_device_group() -> String {
    "DEFAULT".into()
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    #[test]
    fn file_protocols_can_be_the_only_method_and_keep_custom_ports() {
        for protocol in ["ftp", "sftp", "smb", "nfs", "winrm"] {
            let mut layout = DeviceLayout {
                methods: vec![DeviceMethod {
                    protocol: protocol.into(),
                    port: 2445,
                    options: Default::default(),
                }],
                accounts: vec![],
            };
            assert!(layout.validate(protocol).is_ok());
            assert!(layout.validate("ssh").is_err());
            layout.methods.push(layout.methods[0].clone());
            assert!(layout.validate(protocol).is_err());
        }
    }
}
