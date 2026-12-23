pub mod alerts;
pub mod assets;
pub mod audit;
pub mod auth;
pub mod iam;
pub mod idcl;
pub mod remote;
pub mod snmp;
pub mod snmp_action;
pub mod snmp_trigger;
pub mod storage;
pub mod system;
pub mod user_center;

/// 单项状态修改复用原写权限，部分请求不允许夹带其他字段。
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnabledPatch {
    pub id: String,
    pub enabled: bool,
    pub op_token: String,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
pub enum StatusOrSave<T> {
    Status(EnabledPatch),
    Save(Box<T>),
}

#[cfg(test)]
mod status_patch_tests {
    use super::StatusOrSave;
    use crate::domain::iam::RoleSaveRequest;
    use serde_json::json;

    #[test]
    fn partial_status_requires_a_boolean_and_rejects_extra_properties() {
        let input = json!({"id":"role-a","enabled":false,"opToken":"test"});
        assert!(matches!(
            serde_json::from_value::<StatusOrSave<RoleSaveRequest>>(input.clone()),
            Ok(StatusOrSave::Status(_))
        ));
        for (field, value) in [
            ("enabled", json!(null)),
            ("enabled", json!("false")),
            ("description", json!("其他改动")),
        ] {
            let mut invalid = input.clone();
            invalid[field] = value;
            assert!(serde_json::from_value::<StatusOrSave<RoleSaveRequest>>(invalid).is_err());
        }
    }
}
