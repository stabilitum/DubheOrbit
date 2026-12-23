//! 身份域独立计算密码材料。业务变更、凭据生效、会话撤销和审计共享一次提交。
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::error::AppError;
use crate::password_policy::PasswordPolicy;
use crate::plugin::identity_executor::IdentityExecutorClient;
use crate::service::system::SystemService;
use crate::state::AppState;

pub(crate) struct PreparedPassword {
    operation: Uuid,
    policy: PasswordPolicy,
}

pub(crate) struct CredentialCreate {
    pub principal_id: String,
    pub password: PreparedPassword,
}

pub(crate) struct CredentialAdvance {
    pub principal_id: String,
    pub current_version: i64,
}

pub(crate) type CredentialRevoke = CredentialAdvance;

pub(crate) struct CredentialCommit {
    state: AppState,
    authority: IdentityExecutorClient,
}

impl CredentialCommit {
    pub(crate) fn new(state: &AppState) -> Self {
        Self {
            state: state.clone(),
            authority: IdentityExecutorClient::new(
                state.config.identity_executor.socket_path.clone(),
                state.config.identity_executor.hmac_secret.clone(),
            ),
        }
    }

    /// 新建账号时 target 为空，改密时绑定原主体和版本。失败不产生可登录凭据。
    pub(crate) async fn prepare_password(
        &self,
        username: &str,
        password: &str,
        target: Option<(&str, i64)>,
    ) -> Result<PreparedPassword, AppError> {
        let tenant = crate::security::audit_context::current().and_then(|c| c.tenant_id);
        self.prepare_scoped(username, password, target, tenant, None)
            .await
    }

    pub(crate) async fn prepare_scoped(
        &self,
        username: &str,
        password: &str,
        target: Option<(&str, i64)>,
        tenant: Option<Uuid>,
        invitation: Option<&str>,
    ) -> Result<PreparedPassword, AppError> {
        let policy = SystemService::new(self.state.clone())
            .password_policy()
            .await?;
        if !policy.accepts_password(username, password) {
            return Err(AppError::BadRequest("密码不符合安全策略".into()));
        }
        let operation = Uuid::new_v4();
        self.authority.prepare_credential(serde_json::json!({
            "operationId": operation, "policy": policy, "username": username, "password": password,
            "tenantId": tenant, "invitationId": invitation,
            "actor": crate::security::audit_context::current().map(|c| c.actor_id).filter(|a| !a.is_empty()),
            "principalId": target.map(|t| t.0), "expected": target.map(|t| t.1)
        })).await?;
        Ok(PreparedPassword { operation, policy })
    }

    pub(crate) async fn commit_create(
        &self,
        tx: Transaction<'_, Postgres>,
        credential: CredentialCreate,
    ) -> Result<(), AppError> {
        self.commit_password(tx, &credential.principal_id, credential.password)
            .await
    }

    /// 写事务中复核有效策略，数据库同时校验实际变更、操作者、账号及版本。
    pub(crate) async fn commit_password(
        &self,
        mut tx: Transaction<'_, Postgres>,
        principal_id: &str,
        prepared: PreparedPassword,
    ) -> Result<(), AppError> {
        let policy = SystemService::new(self.state.clone())
            .password_policy_in_transaction(&mut tx)
            .await?;
        if policy != prepared.policy {
            return Err(AppError::Conflict("密码策略已变更，请重新提交".into()));
        }
        let session = crate::security::audit_context::SESSION_DIGEST
            .try_with(Clone::clone)
            .ok();
        sqlx::query("SELECT identity.commit_password($1,$2,$3)")
            .bind(prepared.operation)
            .bind(principal_id)
            .bind(session)
            .execute(&mut *tx)
            .await
            .map_err(identity_error)?;
        Ok(tx.commit().await?)
    }

    pub(crate) async fn commit_advances(
        &self,
        tx: Transaction<'_, Postgres>,
        credentials: Vec<CredentialAdvance>,
    ) -> Result<(), AppError> {
        Self::batch(
            tx,
            credentials,
            "SELECT identity.sync_credentials($1,$2,$3)",
        )
        .await
    }

    pub(crate) async fn commit_revokes(
        &self,
        tx: Transaction<'_, Postgres>,
        credentials: Vec<CredentialRevoke>,
    ) -> Result<(), AppError> {
        Self::batch(
            tx,
            credentials,
            "SELECT identity.revoke_credentials($1,$2,$3)",
        )
        .await
    }

    async fn batch(
        mut tx: Transaction<'_, Postgres>,
        credentials: Vec<CredentialAdvance>,
        statement: &'static str,
    ) -> Result<(), AppError> {
        if !credentials.is_empty() {
            let session = crate::security::audit_context::SESSION_DIGEST
                .try_with(Clone::clone)
                .map_err(|_| AppError::Unauthorized)?;
            let (ids, versions): (Vec<_>, Vec<_>) = credentials
                .into_iter()
                .map(|c| (c.principal_id, c.current_version))
                .unzip();
            sqlx::query(statement)
                .bind(ids)
                .bind(versions)
                .bind(session)
                .execute(&mut *tx)
                .await
                .map_err(identity_error)?;
        }
        Ok(tx.commit().await?)
    }
}

fn identity_error(error: sqlx::Error) -> AppError {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("40001" | "23505") => AppError::Conflict("身份版本或登录名冲突".into()),
        Some("42501") => AppError::Unauthorized,
        _ => error.into(),
    }
}
