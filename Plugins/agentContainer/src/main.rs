//! AgentContainer 目前只能自检，未提供网络监听、工具调用或进程执行能力。
mod environment;
mod mcp;

use std::process::ExitCode;

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    name: String,
    enabled: bool,
    mcp: mcp::McpConfig,
    environment: environment::AgentEnvironment,
}

fn inactive(source: &str) -> bool {
    serde_json::from_str::<Manifest>(source).is_ok_and(|config| {
        config.name == "AgentContainer"
            && !config.enabled
            && config.mcp.inactive()
            && config.environment.inactive()
    })
}

fn main() -> ExitCode {
    if std::env::args_os().skip(1).eq(["--check"]) && inactive(include_str!("../plugin.json")) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_active_or_unknown_configuration() {
        let source = include_str!("../plugin.json");
        assert!(inactive(source));
        assert!(!inactive(&source.replace("false", "true")));
        assert!(!inactive(&source.replace("[]", "[1]")));
        assert!(!inactive(&source.replace("servers", "unknown")));
        assert!(!inactive("null"));
    }
}
