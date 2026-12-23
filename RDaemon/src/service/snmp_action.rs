use axum::http::HeaderMap;
use uuid::Uuid;

use crate::domain::snmp_action::{ActionDispatchView, ActionRuleView, SaveActionRuleRequest};
use crate::error::AppError;
use crate::plugin::snmp_executor::{SnmpActionRuleWrite, SnmpExecutorClient};
use crate::service::auth::AuthService;
use crate::service::snmp_action_dsl::parse_rule;
use crate::state::AppState;
use crate::time::now_epoch_millis;

const MAX_RULE_NAME_BYTES: usize = 255;
const MAX_DESCRIPTION_BYTES: usize = 1000;
const MAX_RULE_TEXT_BYTES: usize = 4000;
const MAX_ID_BYTES: usize = 64;
const MIN_PRIORITY: i32 = 0;
const MAX_PRIORITY: i32 = 10_000;
const DEFAULT_PRIORITY: i32 = 100;

/// The normalized, validated field set produced from a `SaveActionRuleRequest`. Holds owned strings
/// so the caller can borrow them for the write. Separating validation (including DSL parse) from
/// 持久化通过 SNMP Executor 完成，业务规则保留在控制面服务中。
struct ValidatedActionRule {
    id: String,
    name: String,
    rule_text: String,
    priority: i32,
    enabled: bool,
    description: Option<String>,
}

/// Normalizes and validates an action-rule save request. Enforces business logic: `rule_text` must
/// parse under the DSL engine (rejecting unknown fields/actions/malformed syntax before any database
/// access); name/description are length- and content-validated; priority is range-checked. `id` is
/// generated when absent (create). Rejects unknown/malformed input before touching the database.
fn validate_action_rule_request(
    req: &SaveActionRuleRequest,
) -> Result<ValidatedActionRule, AppError> {
    let name = crate::security::input::normalize_required_single_line(
        &req.name,
        "name",
        MAX_RULE_NAME_BYTES,
    )?;

    // 比较符属于规则语法，普通展示文本的尖括号限制不适用于运算符。
    let rule_text = req.rule_text.trim();
    if rule_text.is_empty()
        || req.rule_text.len() > MAX_RULE_TEXT_BYTES
        || req
            .rule_text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(AppError::BadRequest(
            "规则内容为空、过长或包含无效控制字符".into(),
        ));
    }
    parse_rule(rule_text)
        .map_err(|error| AppError::BadRequest(format!("规则语法错误：{error}")))?;

    let description = match &req.description {
        Some(desc) if !desc.trim().is_empty() => {
            Some(crate::security::input::normalize_optional_multiline(
                desc,
                "description",
                MAX_DESCRIPTION_BYTES,
            )?)
        }
        _ => None,
    };

    let priority = req.priority.unwrap_or(DEFAULT_PRIORITY);
    if !(MIN_PRIORITY..=MAX_PRIORITY).contains(&priority) {
        return Err(AppError::BadRequest(format!(
            "priority must be between {MIN_PRIORITY} and {MAX_PRIORITY}"
        )));
    }

    let id = match &req.id {
        Some(raw) => crate::security::input::normalize_identifier(raw, "id", MAX_ID_BYTES)?,
        None => format!("actrule-{}", Uuid::new_v4()),
    };

    Ok(ValidatedActionRule {
        id,
        name,
        rule_text: rule_text.to_owned(),
        priority,
        enabled: req.enabled.unwrap_or(true),
        description,
    })
}

const MAX_ALERT_ID_BYTES: usize = 64;

#[derive(Clone)]
pub struct ActionRuleService {
    state: AppState,
    executor: SnmpExecutorClient,
}

pub(super) fn rule_tenant() -> Result<Uuid, AppError> {
    crate::security::audit_context::current()
        .and_then(|context| context.tenant_id)
        .ok_or(AppError::Unauthorized)
}

impl ActionRuleService {
    pub fn new(state: AppState) -> Self {
        let executor = SnmpExecutorClient::new(
            state
                .config
                .plugins
                .snmp_watcher
                .api
                .executor_socket_path
                .clone(),
        );
        Self { state, executor }
    }

    /// 返回按优先级排序的动作规则；只通过 SNMP Executor 读取权威库。
    pub async fn list_rules(&self) -> Result<Vec<ActionRuleView>, AppError> {
        let records = self.executor.list_action_rules(rule_tenant()?).await?;
        Ok(records.into_iter().map(Into::into).collect())
    }

    /// Returns one action rule by id, or 404 when it does not exist. Read-only.
    pub async fn get_rule(&self, id: &str) -> Result<ActionRuleView, AppError> {
        let record = self
            .executor
            .get_action_rule(rule_tenant()?, id)
            .await?
            .ok_or(AppError::NotFound("action rule not found".to_string()))?;
        Ok(record.into())
    }

    /// 仅修改启停状态，保留未提交的属性。
    pub async fn set_status(
        &self,
        headers: &HeaderMap,
        patch: crate::domain::EnabledPatch,
    ) -> Result<ActionRuleView, AppError> {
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
                crate::security::op_token_scope::SNMP_ACTION_RULE_WRITE,
            )
            .await?;
        if !self
            .executor
            .set_snmp_action_rule_status(rule_tenant()?, &id, patch.enabled)
            .await?
        {
            return Err(AppError::NotFound("记录不存在".into()));
        }
        self.get_rule(&id).await
    }

    /// 消耗本次操作票据并校验 DSL。无 ID 时创建；指定 ID 时只能编辑当前租户已有的规则，否则返回 404。
    pub async fn save_rule(
        &self,
        headers: &HeaderMap,
        request: SaveActionRuleRequest,
    ) -> Result<ActionRuleView, AppError> {
        let op_token = crate::security::input::normalize_required_single_line(
            &request.op_token,
            "op token",
            512,
        )?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::SNMP_ACTION_RULE_WRITE,
            )
            .await?;

        let rule = validate_action_rule_request(&request)?;
        let now = now_epoch_millis();

        let values = SnmpActionRuleWrite {
            edit_existing: request.id.is_some(),
            id: &rule.id,
            name: &rule.name,
            rule_text: &rule.rule_text,
            priority: rule.priority,
            enabled: rule.enabled,
            description: rule.description.as_deref(),
            now_epoch_millis: now,
        };

        let record = self
            .executor
            .upsert_action_rule(rule_tenant()?, &values)
            .await?
            .ok_or_else(|| AppError::NotFound("规则不存在".into()))?;
        Ok(record.into())
    }

    /// Deletes an action rule after re-authorizing via a session op-token (scope
    /// `snmp.action-rule.delete`). Returns true when the rule was found and deleted, false otherwise.
    /// Side effect: op-token consumption plus one DELETE.
    pub async fn delete_rule(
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
                crate::security::op_token_scope::SNMP_ACTION_RULE_DELETE,
            )
            .await?;
        self.executor.delete_action_rule(rule_tenant()?, id).await
    }

    /// Returns the action-dispatch log for one alert (newest first) so the alert panel can show which
    /// actions fired and their outbox status. `alert_id` is normalized to reject malformed input.
    /// Read-only.
    pub async fn list_alert_dispatches(
        &self,
        alert_id: &str,
    ) -> Result<Vec<ActionDispatchView>, AppError> {
        let alert_id = self.visible_alert_id(alert_id).await?;
        let records = self
            .executor
            .list_action_dispatches(rule_tenant()?, &alert_id)
            .await?;
        Ok(records.into_iter().map(Into::into).collect())
    }

    /// 重新授权并重放一条死信通知。仅允许 `dead_letter` 终态进入待投递状态，避免重复发送
    /// 已成功的消息；op-token 在任何数据库状态改变前消费。
    pub async fn replay_dead_letter(
        &self,
        headers: &HeaderMap,
        op_token: &str,
        alert_id: &str,
        id: &str,
    ) -> Result<bool, AppError> {
        let op_token =
            crate::security::input::normalize_required_single_line(op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::SNMP_ACTION_DISPATCH_REPLAY,
            )
            .await?;
        let alert_id = self.visible_alert_id(alert_id).await?;
        self.executor
            .replay_notification_dead_letter(rule_tenant()?, &alert_id, id, now_epoch_millis())
            .await
    }

    async fn visible_alert_id(&self, raw: &str) -> Result<String, AppError> {
        let alert_id =
            crate::security::input::normalize_identifier(raw, "alertId", MAX_ALERT_ID_BYTES)?;
        let repository = crate::repository::alerts::AlertRepository::new(
            self.state.data_access.database().clone(),
        );
        if !repository.is_visible(&alert_id).await? {
            return Err(AppError::NotFound("告警或投递记录不存在".into()));
        }
        Ok(alert_id)
    }
}
