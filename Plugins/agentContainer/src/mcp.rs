use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct McpConfig {
    enabled: bool,
    servers: Vec<serde_json::Value>,
}

impl McpConfig {
    pub(super) fn inactive(&self) -> bool {
        !self.enabled && self.servers.is_empty()
    }
}
