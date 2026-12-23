use serde_json::Value;
use std::sync::LazyLock;

// 目录只含上游描述与发布状态；能登记不能作为执行授权。
pub(crate) static CATALOG: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../Plugins/ExtraConnection/dbx/catalog.json"
    ))
    .expect("发布包内的 DBX 目录必须有效")
});

pub(crate) fn network_profile(protocol: &str) -> Option<&'static Value> {
    let id = protocol.strip_prefix("db:")?;
    CATALOG["profiles"].as_array()?.iter().find(|profile| {
        profile["id"].as_str() == Some(id) && profile["networkOnly"].as_bool() == Some(true)
    })
}

pub(crate) fn supports(protocol: &str, operation: &str) -> bool {
    network_profile(protocol)
        .and_then(|p| p["operations"].as_array())
        .is_some_and(|ops| ops.iter().any(|op| op.as_str() == Some(operation)))
}

pub(crate) fn valid_options(
    protocol: &str,
    options: &std::collections::BTreeMap<String, String>,
) -> bool {
    if options.is_empty() {
        return !protocol.starts_with("db:") || network_profile(protocol).is_some();
    }
    let Some(fields) = network_profile(protocol).and_then(|p| p["parameters"].as_array()) else {
        return false;
    };
    options.iter().all(|(key, value)| {
        fields.iter().any(|f| f["key"].as_str() == Some(key))
            && value.len() <= 128
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-$".contains(&b))
    })
}

pub(crate) const POLICY_KEY: &str = "database_connections.policy";

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DatabasePolicy {
    pub enabled: bool,
    pub disabled_drivers: std::collections::BTreeSet<String>,
    pub query_timeout_seconds: u16,
    pub session_limit: u16,
    pub page_size: u16,
    pub max_rows: u16,
    pub connect_timeout_seconds: u8,
}

impl Default for DatabasePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            disabled_drivers: Default::default(),
            connect_timeout_seconds: 10,
            query_timeout_seconds: 30,
            session_limit: 16,
            page_size: 100,
            max_rows: 1000,
        }
    }
}

impl DatabasePolicy {
    pub fn allows(&self, protocol: &str) -> bool {
        self.availability(protocol) == "available"
    }

    pub fn availability(&self, protocol: &str) -> &'static str {
        let Some(family) = network_profile(protocol).and_then(|p| p["executor"].as_str()) else {
            return "unsupported";
        };
        if !self.enabled {
            "workspace_disabled"
        } else if self.disabled_drivers.contains(family) {
            "driver_disabled"
        } else if !import_available(family) {
            "missing_driver"
        } else {
            "available"
        }
    }

    pub fn valid(&self) -> bool {
        self.disabled_drivers.iter().all(|id| {
            CATALOG["profiles"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|r| r["executor"].as_str() == Some(id.as_str()))
            })
        }) && (1..=10).contains(&self.connect_timeout_seconds)
            && (1..=120).contains(&self.query_timeout_seconds)
            && (1..=64).contains(&self.session_limit)
            && (1..=500).contains(&self.page_size)
            && (self.page_size..=10000).contains(&self.max_rows)
    }
}

pub(crate) async fn policy(
    state: &crate::state::AppState,
) -> Result<DatabasePolicy, crate::error::AppError> {
    use crate::error::AppError;
    let repo =
        crate::repository::system::SystemRepository::new(state.data_access.database().clone());
    let settings = repo.load_settings(&[POLICY_KEY]).await?;
    let value: DatabasePolicy = match settings.get(POLICY_KEY) {
        Some(row) => serde_json::from_str(&row.setting_value).map_err(AppError::internal_from)?,
        None => DatabasePolicy::default(),
    };
    if !value.valid() {
        return Err(AppError::Internal);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_separates_registration_from_runtime_availability() {
        let mut cfg = DatabasePolicy::default();
        assert_eq!(cfg.availability("db:postgres"), "workspace_disabled");
        cfg.enabled = true;
        assert_eq!(cfg.availability("db:postgres"), "available");
        assert_eq!(cfg.availability("db:sqlite"), "unsupported");
        assert_eq!(cfg.availability("db:does-not-exist"), "unsupported");
        cfg.disabled_drivers.insert("postgres".into());
        assert_eq!(cfg.availability("db:postgres"), "driver_disabled");
        assert!(!cfg.allows("db:postgres"));
    }

    #[test]
    fn registration_uses_network_profiles_only() {
        for p in [
            "db:sqlite",
            "db:access",
            "db:duckdb",
            "db:jdbc",
            "db:jdbcx",
            "db:no-such-driver",
            "mysql",
        ] {
            assert!(network_profile(p).is_none());
        }
        for p in [
            "db:mysql",
            "db:postgres",
            "db:sqlserver",
            "db:oracle",
            "db:mariadb",
            "db:mongodb",
            "db:redis",
            "db:snowflake",
        ] {
            assert!(network_profile(p).is_some());
        }
        assert_eq!(network_profile("db:mariadb").unwrap()["dbType"], "mysql");
    }
}

const DRIVER_DIR: &str = "/var/lib/adms-dbx-drivers";

#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct ImportSpec {
    version: String,
    artifact: String,
    sha256: String,
    size: usize,
}

static IMPORTS: LazyLock<std::collections::BTreeMap<String, ImportSpec>> = LazyLock::new(|| {
    let manifest: std::collections::BTreeMap<String, Value> = serde_json::from_str(include_str!(
        "../../Plugins/ExtraConnection/dbx/engines.json"
    ))
    .expect("无效的执行器清单");
    manifest
        .into_iter()
        .filter(|(_, v)| v["distribution"] == "admin_import")
        .map(|(key, v)| (key, serde_json::from_value(v).expect("无效的离线驱动清单")))
        .collect()
});

fn driver_path(spec: &ImportSpec) -> std::path::PathBuf {
    std::path::Path::new(DRIVER_DIR).join(format!("{}.jar", spec.sha256))
}

fn import_available(family: &str) -> bool {
    IMPORTS.get(family).is_none_or(|spec| {
        driver_path(spec)
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() == spec.size as u64)
    })
}

pub(crate) fn driver_inventory() -> Value {
    Value::Array(IMPORTS.iter().map(|(id, spec)| serde_json::json!({"id": id, "spec": spec, "installed": import_available(id)})).collect())
}

fn identify_import(bytes: &[u8]) -> Option<(&'static String, &'static ImportSpec)> {
    use sha2::{Digest, Sha256};
    let candidates = IMPORTS.iter().filter(|(_, spec)| spec.size == bytes.len());
    candidates.clone().next()?;
    let digest = format!("{:x}", Sha256::digest(bytes));
    candidates
        .into_iter()
        .find(|(_, spec)| spec.sha256 == digest)
}

pub(crate) fn install_driver(bytes: &[u8]) -> Result<&'static str, crate::error::AppError> {
    use crate::error::AppError;
    use std::{fs, io::Write};
    let (family, spec) = identify_import(bytes)
        .ok_or_else(|| AppError::BadRequest("文件与支持的厂商驱动版本或 SHA-256 不符".into()))?;
    // 临时文件和最终文件在同一文件系统内；并发导入相同摘要的结果相同。
    let tmp = std::path::Path::new(DRIVER_DIR).join(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(AppError::internal_from)?;
    let installed = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, driver_path(spec))?;
        fs::File::open(DRIVER_DIR)?.sync_all()
    })();
    if installed.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(AppError::Internal);
    }
    Ok(family.as_str())
}
