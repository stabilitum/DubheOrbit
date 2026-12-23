use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageConfigurationView {
    pub targets: Vec<StorageTargetView>,
    pub policies: Vec<StoragePolicyView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageTargetView {
    pub name: String,
    pub kind: String,
    pub endpoint: Option<String>,
    pub base_path: String,
    pub credential_configured: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoragePolicyView {
    pub name: String,
    pub namespace: String,
    pub retention_days: Option<i32>,
    pub max_retries: i32,
    pub retry_base_seconds: i32,
    pub targets: Vec<StoragePolicyTargetView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoragePolicyTargetView {
    pub target_name: String,
    pub required: bool,
    pub priority: i16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveStorageTargetRequest {
    pub name: String,
    pub kind: String,
    pub endpoint: Option<String>,
    pub base_path: String,
    pub credential_ref: Option<String>,
    pub enabled: bool,
    /// 二次授权 token（scope `storage.config.write`）；缺失即拒绝。
    pub op_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveStoragePolicyRequest {
    pub name: String,
    pub namespace: String,
    pub retention_days: Option<i32>,
    pub max_retries: i32,
    pub retry_base_seconds: i32,
    pub targets: Vec<SaveStoragePolicyTargetRequest>,
    /// 二次授权 token（scope `storage.config.write`）；缺失即拒绝。
    pub op_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveStoragePolicyTargetRequest {
    pub target_name: String,
    pub required: bool,
    pub priority: i16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FormatReplicaRequest {
    pub policy: String,
    pub target: String,
    pub op_token: String,
}
