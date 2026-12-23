use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AgentEnvironment {
    enabled: bool,
    providers: Vec<serde_json::Value>,
}

impl AgentEnvironment {
    pub(super) fn inactive(&self) -> bool {
        !self.enabled && self.providers.is_empty()
    }
}
