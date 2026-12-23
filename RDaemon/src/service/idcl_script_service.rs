//! IDCL 控制面服务。
//!
//! 本模块只负责 HTTP 会话、op-token 再授权和输入边界；脚本编译、执行、持久化、沙箱表、审计
//! 和统计全部由独立 IDCL-Executor 完成。这里不存在 `sqlx` 查询，避免 RDaemon 越过 IPC 直接
//! 访问 `adms_idcl`。

use axum::http::HeaderMap;

use crate::domain::idcl::{
    IdclAuditView, IdclScriptView, SaveScriptRequest, TestScriptRequest, TestScriptResult,
};
use crate::error::AppError;
use crate::plugin::idcl_executor::IdclExecutorClient;
use crate::service::auth::AuthService;
use crate::state::AppState;

const MAX_ID_BYTES: usize = 64;

#[derive(Clone)]
pub struct IdclScriptService {
    state: AppState,
}

impl IdclScriptService {
    pub fn new(state: AppState) -> Self {
        Self { state }
    }

    fn client(&self) -> Result<IdclExecutorClient, AppError> {
        IdclExecutorClient::from_config(&self.state.config.idcl_executor)
    }

    pub async fn list_bindings(
        &self,
        query: &crate::domain::idcl::BindingPageQuery,
    ) -> Result<serde_json::Value, AppError> {
        self.client()?.list_bindings(query).await
    }

    pub async fn list_runs(
        &self,
        query: &crate::domain::idcl::RunPageQuery,
    ) -> Result<serde_json::Value, AppError> {
        self.client()?.list_runs(query).await
    }

    pub async fn list_scripts(&self) -> Result<Vec<IdclScriptView>, AppError> {
        self.client()?.list_scripts().await
    }

    pub async fn get_script(&self, id: &str) -> Result<IdclScriptView, AppError> {
        let id = crate::security::input::normalize_identifier(id, "scriptId", MAX_ID_BYTES)?;
        self.client()?.get_script(&id).await
    }

    pub async fn list_audits(&self, script_id: &str) -> Result<Vec<IdclAuditView>, AppError> {
        let id = crate::security::input::normalize_identifier(script_id, "scriptId", MAX_ID_BYTES)?;
        self.client()?.list_audits(&id).await
    }

    /// 仅修改启停状态，保留未提交的属性。
    pub async fn set_status(
        &self,
        headers: &HeaderMap,
        patch: crate::domain::EnabledPatch,
    ) -> Result<IdclScriptView, AppError> {
        let id = crate::security::input::normalize_identifier(&patch.id, "id", 64)?;
        let token = crate::security::input::normalize_required_single_line(
            &patch.op_token,
            "op token",
            512,
        )?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &token,
                crate::security::op_token_scope::IDCL_SCRIPT_WRITE,
            )
            .await?;
        if !self
            .client()?
            .set_idcl_scripts_status(&id, patch.enabled)
            .await?
        {
            return Err(AppError::NotFound("记录不存在".into()));
        }
        self.get_script(&id).await
    }

    pub async fn save_script(
        &self,
        headers: &HeaderMap,
        request: SaveScriptRequest,
    ) -> Result<IdclScriptView, AppError> {
        let op_token = crate::security::input::normalize_required_single_line(
            &request.op_token,
            "op token",
            512,
        )?;
        let auth = AuthService::new(self.state.clone());
        auth.consume_op_token(
            headers,
            &op_token,
            crate::security::op_token_scope::IDCL_SCRIPT_WRITE,
        )
        .await?;
        let created_by = auth.current_session(headers).await?.user_id;
        self.client()?.save_script(&request, &created_by).await
    }

    pub async fn delete_script(
        &self,
        headers: &HeaderMap,
        op_token: &str,
        id: &str,
    ) -> Result<bool, AppError> {
        let op_token =
            crate::security::input::normalize_required_single_line(op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::IDCL_SCRIPT_DELETE,
            )
            .await?;
        let id = crate::security::input::normalize_identifier(id, "scriptId", MAX_ID_BYTES)?;
        self.client()?.delete_script(&id).await
    }

    pub async fn test_script(
        &self,
        headers: &HeaderMap,
        request: TestScriptRequest,
    ) -> Result<TestScriptResult, AppError> {
        let op_token = crate::security::input::normalize_required_single_line(
            &request.op_token,
            "op token",
            512,
        )?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::IDCL_SCRIPT_TEST,
            )
            .await?;
        self.client()?.test_script(&request).await
    }
}
