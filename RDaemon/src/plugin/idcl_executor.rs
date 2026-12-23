//! IDCL-Executor 的受限 Unix IPC 客户端。
//!
//! RDaemon 在这里完成会话授权后的请求封装和签名；脚本编译、解释、沙箱 SQL、脚本元数据、
//! 审计与统计均由独立 `adms-idcl` 进程执行。客户端不持有 `adms_idcl` 连接信息。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use uuid::Uuid;

use crate::config::IdclExecutorSection;
use crate::domain::idcl::{
    IdclAuditView, IdclEvent, IdclScriptView, SaveScriptRequest, TestScriptRequest,
    TestScriptResult, TimerCandidate,
};
use crate::error::AppError;
use crate::ipc_signing::canonical_json_bytes;

type HmacSha256 = Hmac<Sha256>;
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const REQUEST_TTL_SECONDS: i64 = 330;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(315);

#[derive(Clone)]
pub struct IdclExecutorClient {
    socket_path: String,
    hmac_secret: String,
}

impl IdclExecutorClient {
    pub fn from_config(config: &IdclExecutorSection) -> Result<Self, AppError> {
        if config.socket_path != "/run/devicemanage/idcl-executor/control.sock"
            || config.hmac_secret.len() < 32
            || config.hmac_secret.contains(char::is_whitespace)
        {
            return Err(AppError::Config("IDCL-Executor IPC 配置非法".to_string()));
        }
        Ok(Self {
            socket_path: config.socket_path.clone(),
            hmac_secret: config.hmac_secret.clone(),
        })
    }

    /// 通过签名 IPC 确认执行器与脚本库就绪，不读取租户业务数据。
    pub async fn health(&self) -> Result<(), AppError> {
        let response = self.exchange(json!({"action": "health"})).await?;
        self.require_ok(&response)
    }

    pub async fn list_bindings(
        &self,
        query: &crate::domain::idcl::BindingPageQuery,
    ) -> Result<Value, AppError> {
        query.validate()?;
        let mut response = self
            .exchange(json!({"action": "list_bindings", "query": query}))
            .await?;
        self.require_ok(&response)?;
        response
            .get_mut("page")
            .map(Value::take)
            .ok_or(AppError::Internal)
    }

    pub async fn list_runs(
        &self,
        query: &crate::domain::idcl::RunPageQuery,
    ) -> Result<Value, AppError> {
        query.validate()?;
        let mut response = self
            .exchange(json!({"action": "list_runs", "query": query}))
            .await?;
        self.require_ok(&response)?;
        response
            .get_mut("page")
            .map(Value::take)
            .ok_or(AppError::Internal)
    }

    pub async fn list_scripts(&self) -> Result<Vec<IdclScriptView>, AppError> {
        let response = self.exchange(json!({"action": "list_scripts"})).await?;
        self.require_ok(&response)?;
        serde_json::from_value(
            response
                .get("scripts")
                .cloned()
                .unwrap_or_else(|| json!([])),
        )
        .map_err(AppError::internal_from)
    }

    pub async fn get_script(&self, id: &str) -> Result<IdclScriptView, AppError> {
        let response = self
            .exchange(json!({"action": "get_script", "id": id}))
            .await?;
        self.require_ok(&response)?;
        response
            .get("script")
            .cloned()
            .ok_or(AppError::Internal)
            .and_then(|value| serde_json::from_value(value).map_err(AppError::internal_from))
    }

    pub async fn list_audits(&self, script_id: &str) -> Result<Vec<IdclAuditView>, AppError> {
        let response = self
            .exchange(json!({"action": "list_audits", "scriptId": script_id}))
            .await?;
        self.require_ok(&response)?;
        serde_json::from_value(response.get("audits").cloned().unwrap_or_else(|| json!([])))
            .map_err(AppError::internal_from)
    }

    pub async fn set_idcl_scripts_status(&self, id: &str, enabled: bool) -> Result<bool, AppError> {
        let response = self
            .exchange(json!({"action":"set_idcl_scripts_status","id":id,"enabled":enabled}))
            .await?;
        self.require_ok(&response)?;
        response
            .get("updated")
            .and_then(Value::as_bool)
            .ok_or(AppError::Internal)
    }

    pub async fn save_script(
        &self,
        request: &SaveScriptRequest,
        created_by: &str,
    ) -> Result<IdclScriptView, AppError> {
        let mut payload = serde_json::to_value(request).map_err(AppError::internal_from)?;
        payload
            .as_object_mut()
            .ok_or(AppError::Internal)?
            .remove("opToken");
        let response = self
            .exchange(json!({"action": "save_script", "request": payload, "createdBy": created_by}))
            .await?;
        self.require_ok(&response)?;
        response
            .get("script")
            .cloned()
            .ok_or(AppError::Internal)
            .and_then(|value| serde_json::from_value(value).map_err(AppError::internal_from))
    }

    pub async fn delete_script(&self, id: &str) -> Result<bool, AppError> {
        let response = self
            .exchange(json!({"action": "delete_script", "id": id}))
            .await?;
        self.require_ok(&response)?;
        Ok(response
            .get("deleted")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    pub async fn test_script(
        &self,
        request: &TestScriptRequest,
    ) -> Result<TestScriptResult, AppError> {
        let mut payload = serde_json::to_value(request).map_err(AppError::internal_from)?;
        payload
            .as_object_mut()
            .ok_or(AppError::Internal)?
            .remove("opToken");
        let response = self
            .exchange(json!({"action": "test_script", "request": payload}))
            .await?;
        self.require_ok(&response)?;
        serde_json::from_value(response.get("result").cloned().unwrap_or_else(|| json!({})))
            .map_err(AppError::internal_from)
    }

    pub async fn due_timers(&self, tenant: Uuid) -> Result<Vec<TimerCandidate>, AppError> {
        let response = self
            .exchange_in_realm(json!({"action":"due_timers"}), Some(tenant))
            .await?;
        self.require_ok(&response)?;
        serde_json::from_value(response["timers"].clone()).map_err(AppError::internal_from)
    }

    pub async fn claim_timer(
        &self,
        tenant: Uuid,
        timer: &TimerCandidate,
        allowed: bool,
        decision_at: i64,
    ) -> Result<(), AppError> {
        let response=self.exchange_in_realm(json!({"action":"claim_timer","timer":timer,"allowed":allowed,"decisionAt":decision_at}),Some(tenant)).await?;
        self.require_ok(&response)
    }

    pub async fn run_event(&self, event: &IdclEvent) -> Result<u64, AppError> {
        let response = self
            .exchange_in_realm(
                json!({
                    "action": "run_event",
                    "eventType": event.event_type,
                    "payload": event.payload,
                }),
                Some(event.tenant_id),
            )
            .await?;
        self.require_ok(&response)?;
        Ok(response.get("ran").and_then(Value::as_u64).unwrap_or(0))
    }

    pub async fn purge_expired(&self, now: i64) -> Result<u64, AppError> {
        let response = self
            .exchange(json!({"action": "purge_expired", "now": now}))
            .await?;
        self.require_ok(&response)?;
        Ok(response.get("deleted").and_then(Value::as_u64).unwrap_or(0))
    }

    fn require_ok(&self, response: &Value) -> Result<(), AppError> {
        if response.get("ok").and_then(Value::as_bool) == Some(true) {
            return Ok(());
        }
        match response.get("error").and_then(Value::as_str) {
            Some("not_found") => Err(AppError::NotFound("IDCL 资源不存在".to_string())),
            Some("invalid_request") => Err(AppError::BadRequest("IDCL 请求非法".to_string())),
            Some("conflict") => Err(AppError::Conflict("IDCL 状态冲突".to_string())),
            Some("forbidden") => Err(AppError::Forbidden("IDCL 操作被拒绝".to_string())),
            Some("unauthorized") => {
                tracing::error!(error_kind = "idcl_ipc_auth", "控制脚本执行面拒绝服务签名");
                Err(AppError::ServiceUnavailable)
            }
            _ => Err(AppError::Internal),
        }
    }

    async fn exchange(&self, request: Value) -> Result<Value, AppError> {
        let tenant_id = match request.get("action").and_then(Value::as_str) {
            Some("health" | "purge_expired") => None,
            _ => Some(
                crate::security::audit_context::current()
                    .and_then(|ctx| ctx.tenant_id)
                    .ok_or_else(|| AppError::Forbidden("脚本请求缺少租户身份".into()))?,
            ),
        };
        self.exchange_in_realm(request, tenant_id).await
    }

    #[cfg(unix)]
    async fn exchange_in_realm(
        &self,
        mut request: Value,
        tenant_id: Option<Uuid>,
    ) -> Result<Value, AppError> {
        let now = now_seconds();
        let object = request.as_object_mut().ok_or(AppError::Internal)?;
        let action = object.remove("action").ok_or(AppError::Internal)?;
        let arguments = Value::Object(std::mem::take(object));
        request = json!({
            "action": action,
            "arguments": arguments,
        });
        {
            let object = request.as_object_mut().ok_or(AppError::Internal)?;
            if let Some(tenant_id) = tenant_id {
                object.insert("tenantId".into(), json!(tenant_id));
            }
            object.insert(
                "requestId".to_string(),
                Value::String(Uuid::new_v4().to_string()),
            );
            object.insert(
                "nonce".to_string(),
                Value::String(Uuid::new_v4().to_string()),
            );
            object.insert("iat".to_string(), Value::from(now));
            object.insert(
                "exp".to_string(),
                Value::from(now.saturating_add(REQUEST_TTL_SECONDS)),
            );
        }
        let mut mac = HmacSha256::new_from_slice(self.hmac_secret.as_bytes())
            .map_err(AppError::internal_from)?;
        mac.update(&canonical_json_bytes(&request).map_err(AppError::internal_from)?);
        request.as_object_mut().ok_or(AppError::Internal)?.insert(
            "signature".to_string(),
            Value::String(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(mac.finalize().into_bytes()),
            ),
        );
        let mut line = serde_json::to_vec(&request).map_err(AppError::internal_from)?;
        line.push(b'\n');
        let socket_path = self.socket_path.clone();
        let exchange = async move {
            let mut stream = UnixStream::connect(socket_path)
                .await
                .map_err(AppError::internal_from)?;
            stream
                .write_all(&line)
                .await
                .map_err(AppError::internal_from)?;
            let reader = BufReader::new(stream);
            let mut limited = reader.take((MAX_RESPONSE_BYTES + 1) as u64);
            let mut response = Vec::new();
            limited
                .read_until(b'\n', &mut response)
                .await
                .map_err(AppError::internal_from)?;
            if response.is_empty()
                || response.len() > MAX_RESPONSE_BYTES
                || response.last() != Some(&b'\n')
            {
                return Err(AppError::Internal);
            }
            serde_json::from_slice(&response).map_err(AppError::internal_from)
        };
        tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
            .await
            .map_err(AppError::internal_from)?
    }

    #[cfg(not(unix))]
    async fn exchange_in_realm(
        &self,
        _request: Value,
        _tenant_id: Option<Uuid>,
    ) -> Result<Value, AppError> {
        Err(AppError::NotImplemented(
            "IDCL-Executor IPC requires a unix host",
        ))
    }
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executor_auth_failure_does_not_expire_browser_session() {
        let client = IdclExecutorClient {
            socket_path: String::new(),
            hmac_secret: String::new(),
        };
        let error = client
            .require_ok(&json!({"ok": false, "error": "unauthorized"}))
            .unwrap_err();
        assert!(matches!(error, AppError::ServiceUnavailable));
    }
}
