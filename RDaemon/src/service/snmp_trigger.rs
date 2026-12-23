use std::collections::HashMap;

use axum::http::HeaderMap;
use uuid::Uuid;

use super::snmp_action::rule_tenant;
use crate::domain::snmp_trigger::{
    SaveTriggerRuleRequest, TriggerOperator, TriggerRuleRecord, TriggerRuleSummary, TriggerRuleView,
};
use crate::error::AppError;
use crate::plugin::snmp_executor::{SnmpExecutorClient, SnmpTriggerRuleWrite};
use crate::service::auth::AuthService;
use crate::state::AppState;
use crate::time::now_epoch_millis;

const MAX_RULE_NAME_BYTES: usize = 255;
const MAX_DESCRIPTION_BYTES: usize = 1000;
const MAX_THRESHOLD_BYTES: usize = 255;
const MAX_ID_BYTES: usize = 64;
const MIN_NODATA_SECONDS: i32 = 60;
const MAX_NODATA_SECONDS: i32 = 7200;
/// Alert levels a trigger may raise. These become the alert row's `level`, which the frontend
/// `AlertLevel` type (`"WARN" | "ERROR"`) renders. Single source of truth for level validation.
const VALID_LEVELS: [&str; 2] = ["WARN", "ERROR"];
const DEFAULT_LEVEL: &str = "WARN";
const DEFAULT_NODATA_SECONDS: i32 = 300;

/// The normalized, validated field set produced from a `SaveTriggerRuleRequest`. Holds owned
/// strings so the caller can borrow them for the write. Separating validation from persistence
/// 操作符和级别解析集中在控制面，持久化只通过 SNMP Executor 完成。
struct ValidatedRule {
    id: String,
    name: String,
    device_id: Option<String>,
    item_id: Option<String>,
    operator: TriggerOperator,
    threshold: Option<String>,
    nodata_seconds: i32,
    level: String,
    enabled: bool,
    description: Option<String>,
}

/// Normalizes and validates a trigger-rule save request into a `ValidatedRule`. Enforces business
/// logic: operator token must be known; `threshold` is mandatory for comparison operators
/// (gt/ge/lt/le/eq/ne) and forbidden for change/nodata; level must be a known value; nodata window
/// is clamped-checked; ids/name/description are length- and content-validated. `id` is generated
/// when absent (create). Rejects unknown/malformed input before any database access.
fn validate_trigger_rule_request(req: &SaveTriggerRuleRequest) -> Result<ValidatedRule, AppError> {
    let name = crate::security::input::normalize_required_single_line(
        &req.name,
        "name",
        MAX_RULE_NAME_BYTES,
    )?;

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

    let operator = TriggerOperator::from_token(&req.operator)
        .ok_or_else(|| AppError::BadRequest(format!("unknown operator: {}", req.operator)))?;

    let threshold = match (&req.threshold, operator.needs_threshold()) {
        (Some(t), false) if !t.trim().is_empty() => {
            return Err(AppError::BadRequest(format!(
                "operator {} does not use a threshold",
                operator.as_token()
            )));
        }
        (Some(t), true) if !t.trim().is_empty() => {
            Some(crate::security::input::normalize_required_single_line(
                t,
                "threshold",
                MAX_THRESHOLD_BYTES,
            )?)
        }
        (_, true) => {
            return Err(AppError::BadRequest(format!(
                "operator {} requires a threshold",
                operator.as_token()
            )));
        }
        _ => None,
    };

    let device_id = normalize_opt_id(req.device_id.as_deref(), "deviceId")?;
    let item_id = normalize_opt_id(req.item_id.as_deref(), "itemId")?;

    let level = match &req.level {
        Some(raw) if !raw.trim().is_empty() => {
            let candidate = raw.trim().to_ascii_uppercase();
            if !VALID_LEVELS.contains(&candidate.as_str()) {
                return Err(AppError::BadRequest(format!("unknown level: {raw}")));
            }
            candidate
        }
        _ => DEFAULT_LEVEL.to_string(),
    };

    let nodata_seconds = req.nodata_seconds.unwrap_or(DEFAULT_NODATA_SECONDS);
    if !(MIN_NODATA_SECONDS..=MAX_NODATA_SECONDS).contains(&nodata_seconds) {
        return Err(AppError::BadRequest(format!(
            "nodataSeconds must be between {MIN_NODATA_SECONDS} and {MAX_NODATA_SECONDS}"
        )));
    }

    let id = match &req.id {
        Some(raw) if !raw.trim().is_empty() => {
            crate::security::input::normalize_identifier(raw, "id", MAX_ID_BYTES)?
        }
        _ => format!("trigrule-{}", Uuid::new_v4()),
    };

    Ok(ValidatedRule {
        id,
        name,
        device_id,
        item_id,
        operator,
        threshold,
        nodata_seconds,
        level,
        enabled: req.enabled.unwrap_or(true),
        description,
    })
}

/// Normalizes an optional identifier reference (device/item id). Blank collapses to None; a present
/// value must satisfy the shared identifier contract. Existence is not checked here (permissive by
/// design — a rule may target an item created later); the evaluator simply matches nothing until then.
fn normalize_opt_id(value: Option<&str>, field: &'static str) -> Result<Option<String>, AppError> {
    match value {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(
            crate::security::input::normalize_identifier(raw, field, MAX_ID_BYTES)?,
        )),
        _ => Ok(None),
    }
}

#[derive(Clone)]
pub struct TriggerService {
    state: AppState,
    executor: SnmpExecutorClient,
}

impl TriggerService {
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

    /// 执行器按会话租户返回规则，主库再按当前操作者的有效权限过滤；列表和属性共用此边界。
    async fn readable_rules(
        &self,
        records: Vec<TriggerRuleRecord>,
        api: &str,
    ) -> Result<Vec<TriggerRuleView>, AppError> {
        let targets: Vec<_> = records
            .iter()
            .filter_map(|r| r.device_id.as_deref())
            .collect();
        let (devices, wildcard) = self.target_scope(Some(&targets), api, None).await?;
        Ok(records
            .into_iter()
            .filter_map(|record| {
                let name = match &record.device_id {
                    Some(id) => Some(devices.get(id)?.clone()),
                    None if wildcard => None,
                    None => return None,
                };
                let mut rule = TriggerRuleView::from(record);
                rule.device_name = name;
                Some(rule)
            })
            .collect())
    }

    async fn target_scope(
        &self,
        targets: Option<&[&str]>,
        api: &str,
        keyword: Option<&str>,
    ) -> Result<(HashMap<String, String>, bool), AppError> {
        let mut tx = self.state.data_access.database().begin().await?;
        let (sqlx::types::Json(devices), wildcard): (
            sqlx::types::Json<HashMap<String, String>>,
            bool,
        ) = sqlx::query_as(include_str!("../repository/trigger-read-scope.sql"))
            .bind(targets)
            .bind(api)
            .bind(keyword)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok((devices, wildcard))
    }

    /// 以写权限计算选择范围。仅返回设备与监控项标识、显示名，不暴露采集配置或样本。
    pub async fn target_options(
        &self,
        keyword: &str,
        device: Option<&str>,
    ) -> Result<crate::domain::snmp_trigger::TargetOptions, AppError> {
        use crate::domain::snmp_trigger::{TargetOption, TargetOptions};
        let term = keyword.trim();
        if term.len() > 255 || term.chars().any(char::is_control) {
            return Err(AppError::BadRequest("搜索词无效".into()));
        }
        let id = device
            .map(|s| crate::security::input::normalize_identifier(s, "device id", 64))
            .transpose()?;
        let ids = id.as_deref().map(|s| [s]);
        let (devices, wildcard) = self
            .target_scope(
                ids.as_ref().map(|a| a.as_slice()),
                WRITE_API,
                if id.is_none() { Some(term) } else { None },
            )
            .await?;
        let items = match id {
            Some(id) if devices.contains_key(&id) => self
                .executor
                .owned_monitoring(rule_tenant()?, &id)
                .await?
                .1
                .into_iter()
                .map(|i| TargetOption {
                    id: i.id,
                    name: i.name,
                })
                .collect(),
            Some(_) => return Err(rule_missing()),
            None => Vec::new(),
        };
        let mut list: Vec<_> = devices
            .into_iter()
            .map(|(id, name)| TargetOption { id, name })
            .collect();
        list.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
        Ok(TargetOptions {
            list,
            wildcard,
            items,
        })
    }

    /// 修改时同时检查持久化范围和新范围。执行器使用同一版本写入，授权之后被移动的规则不能被覆盖。
    async fn write_revision(
        &self,
        id: Option<&str>,
        new_target: Option<Option<&str>>,
        api: &str,
    ) -> Result<Option<i64>, AppError> {
        let existing = match id {
            Some(id) => Some(
                self.executor
                    .get_trigger_rule(rule_tenant()?, id)
                    .await?
                    .ok_or_else(rule_missing)?,
            ),
            None => None,
        };
        let scopes: Vec<_> = existing
            .iter()
            .map(|r| r.device_id.as_deref())
            .chain(new_target)
            .collect();
        let targets: Vec<_> = scopes.iter().copied().flatten().collect();
        let (devices, wildcard) = self.target_scope(Some(&targets), api, None).await?;
        if scopes.is_empty()
            || !scopes
                .iter()
                .all(|id| id.map_or(wildcard, |id| devices.contains_key(id)))
        {
            return Err(rule_missing());
        }
        Ok(existing.map(|r| r.updated_at))
    }

    /// 返回可见规则，并保留执行器的排序。
    pub async fn list_rules(&self) -> Result<Vec<TriggerRuleSummary>, AppError> {
        let records = self.executor.list_trigger_rules(rule_tenant()?).await?;
        Ok(self
            .readable_rules(records, "GET:/api/v1/snmp/triggers")
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Returns one trigger rule by id, or 404 when it does not exist. Read-only.
    pub async fn get_rule(&self, id: &str) -> Result<TriggerRuleView, AppError> {
        let record = self
            .executor
            .get_trigger_rule(rule_tenant()?, id)
            .await?
            .ok_or(AppError::NotFound("trigger rule not found".to_string()))?;
        self.readable_rules(vec![record], "GET:/api/v1/snmp/triggers/{id}")
            .await?
            .pop()
            .ok_or(AppError::NotFound("trigger rule not found".to_string()))
    }

    /// 仅修改启停状态，保留未提交的属性。
    pub async fn set_status(
        &self,
        headers: &HeaderMap,
        patch: crate::domain::EnabledPatch,
    ) -> Result<crate::domain::snmp_trigger::TriggerWriteResult, AppError> {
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
                crate::security::op_token_scope::SNMP_TRIGGER_RULE_WRITE,
            )
            .await?;
        let revision = self
            .write_revision(Some(&id), None, WRITE_API)
            .await?
            .ok_or_else(rule_missing)?;
        let existing = self
            .executor
            .get_trigger_rule(rule_tenant()?, &id)
            .await?
            .ok_or_else(rule_missing)?;
        if existing.updated_at != revision {
            return Err(rule_conflict());
        }
        let visible = self
            .readable_rules(vec![existing], "GET:/api/v1/snmp/triggers/{id}")
            .await?
            .pop();
        let updated = self
            .executor
            .set_snmp_trigger_rule_status(rule_tenant()?, &id, patch.enabled, revision)
            .await?
            .ok_or_else(rule_conflict)?;
        use crate::domain::snmp_trigger::TriggerWriteResult;
        Ok(match visible {
            Some(previous) => {
                let mut view = TriggerRuleView::from(updated);
                view.device_name = previous.device_name;
                TriggerWriteResult::Detail(Box::new(view))
            }
            None => TriggerWriteResult::Status {
                id: updated.id,
                enabled: updated.enabled,
                updated_at: updated.updated_at,
            },
        })
    }

    /// 创建时使用服务端生成的编号；编辑时要求表单版本与已授权记录一致。
    pub async fn save_rule(
        &self,
        headers: &HeaderMap,
        request: SaveTriggerRuleRequest,
    ) -> Result<TriggerRuleView, AppError> {
        let op_token = crate::security::input::normalize_required_single_line(
            &request.op_token,
            "op token",
            512,
        )?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::SNMP_TRIGGER_RULE_WRITE,
            )
            .await?;

        let rule = validate_trigger_rule_request(&request)?;
        let now = now_epoch_millis();

        let expected_revision = self
            .write_revision(
                request.id.as_ref().map(|_| rule.id.as_str()),
                Some(rule.device_id.as_deref()),
                WRITE_API,
            )
            .await?;
        if request.expected_revision != expected_revision {
            return Err(rule_conflict());
        }
        let values = SnmpTriggerRuleWrite {
            expected_revision,
            id: &rule.id,
            name: &rule.name,
            device_id: rule.device_id.as_deref(),
            item_id: rule.item_id.as_deref(),
            operator: rule.operator.as_token(),
            threshold: rule.threshold.as_deref(),
            nodata_seconds: rule.nodata_seconds,
            level: &rule.level,
            enabled: rule.enabled,
            description: rule.description.as_deref(),
            now_epoch_millis: now,
        };

        let record = self
            .executor
            .upsert_trigger_rule(rule_tenant()?, &values)
            .await?
            .ok_or_else(rule_conflict)?;
        Ok(record.into())
    }

    /// Deletes a trigger rule and its associated state after re-authorizing via a session op-token
    /// (scope `snmp.trigger-rule.delete`). Returns true when the rule was found and deleted, false
    /// when the rule did not exist. Side effect: op-token consumption plus two DELETEs (state +
    /// rule) in a transaction.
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
                crate::security::op_token_scope::SNMP_TRIGGER_RULE_DELETE,
            )
            .await?;
        let revision = self
            .write_revision(Some(id), None, "DELETE:/api/v1/snmp/triggers/{id}")
            .await?
            .ok_or_else(rule_missing)?;
        if !self
            .executor
            .delete_trigger_rule(rule_tenant()?, id, revision)
            .await?
        {
            return Err(rule_conflict());
        }
        Ok(true)
    }
}

const WRITE_API: &str = "POST:/api/v1/snmp/triggers";
fn rule_missing() -> AppError {
    AppError::NotFound("规则或设备不在可管理范围内".into())
}
fn rule_conflict() -> AppError {
    AppError::Conflict("规则已变更，请刷新后重试".into())
}
