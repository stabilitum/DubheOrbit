//! IDCL 域模型：脚本元数据 / 事件绑定 / 审计日志的行投影、API 视图与写请求。
//!
//! 命名与结构对齐 `snmp_action` 域：`*Record` 为 sqlx 行投影（snake_case，仅仓库读写），
//! `*View` 为面向前端的 camelCase 视图（敏感/大字段裁剪），`Save*Request`/`Delete*Request`
//! 为受 `deny_unknown_fields` 保护的入站请求（携带 op-token 做写再授权）。

use serde::{Deserialize, Serialize};

/// 来自执行库的到期绑定快照；授权决定只适用于该绑定的这一次到期时间。
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimerCandidate {
    pub id: i64,
    pub actor: String,
    pub due: i64,
}

/// 脚本元数据行投影，镜像 `idcl_scripts` 表。`compiled_ast` 为可选的编译产物缓存（Phase A
/// 不落盘，保留列以便后续缓存 AST）；`capabilities` 为已授权能力字符串数组。
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct IdclScriptRecord {
    pub id: String,
    pub name: String,
    pub source_text: String,
    pub sandbox_table_name: String,
    pub capabilities: Vec<String>,
    pub enabled: bool,
    pub instruction_budget_per_run: i32,
    pub timeout_seconds: i32,
    pub max_memory_mb: i32,
    pub created_at: i64,
    pub updated_at: i64,
    pub created_by: String,
}

/// 脚本视图（camelCase）。不回传 `compiled_ast`（二进制、无前端用途）；`source_text` 保留
/// 供编辑器回填。`sandbox_table_name` 只读展示，脚本内通过 `{MY_TABLE}` 占位引用。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdclScriptView {
    pub id: String,
    pub name: String,
    pub source_text: String,
    pub sandbox_table_name: String,
    pub capabilities: Vec<String>,
    pub enabled: bool,
    pub instruction_budget_per_run: i32,
    pub timeout_seconds: i32,
    pub max_memory_mb: i32,
    pub event_bindings: Vec<IdclEventBindingView>,
    pub created_at: i64,
    pub updated_at: i64,
    pub created_by: String,
}

/// 事件绑定行投影，镜像 `idcl_event_bindings` 表。一行表示"某脚本的某 event 处理器订阅某事件类型"。
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct IdclEventBindingRecord {
    pub script_id: String,
    pub event_type: String,
    pub handler_function: String,
    pub enabled: bool,
}

/// 事件绑定视图（camelCase），随脚本详情一并返回。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdclEventBindingView {
    pub event_type: String,
    pub handler_function: String,
    pub enabled: bool,
}

impl From<IdclEventBindingRecord> for IdclEventBindingView {
    fn from(record: IdclEventBindingRecord) -> Self {
        Self {
            event_type: record.event_type,
            handler_function: record.handler_function,
            enabled: record.enabled,
        }
    }
}

/// 审计日志行投影，镜像 `idcl_audit_log` 表。记录脚本每次受管副作用（notify/db/log）的结果。
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct IdclAuditRecord {
    pub id: i64,
    pub script_id: String,
    pub run_id: String,
    pub event_type: String,
    pub action: String,
    pub target: Option<String>,
    pub detail: Option<String>,
    pub status: String,
    pub executed_at: i64,
}

/// 审计日志视图（camelCase）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdclAuditView {
    pub id: i64,
    pub script_id: String,
    pub run_id: String,
    pub event_type: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub status: String,
    pub executed_at: i64,
}

impl From<IdclAuditRecord> for IdclAuditView {
    fn from(record: IdclAuditRecord) -> Self {
        Self {
            id: record.id,
            script_id: record.script_id,
            run_id: record.run_id,
            event_type: record.event_type,
            action: record.action,
            target: record.target,
            detail: record.detail,
            status: record.status,
            executed_at: record.executed_at,
        }
    }
}

/// 单条事件绑定的入站表示（随脚本保存请求提交）。`eventType` 必须命中受支持事件白名单，
/// `handlerFunction` 必须是脚本源码中已声明的 `event` 处理器名（服务层交叉校验）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveEventBindingInput {
    pub event_type: String,
    pub handler_function: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

/// 创建/更新脚本请求。`id` 仅更新时出现；未知字段被拒绝。服务层：消费 op-token → 校验/编译
/// 源码 → 交叉校验事件绑定 → 规范化能力 → 落库（含沙箱表创建）。`capabilities` 仅接受
/// Phase A 可用能力，预留能力会被拒绝而非静默忽略（避免"以为授权了"的误解）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveScriptRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub source_text: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub event_bindings: Vec<SaveEventBindingInput>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub instruction_budget_per_run: Option<i32>,
    #[serde(default)]
    pub timeout_seconds: Option<i32>,
    #[serde(default)]
    pub max_memory_mb: Option<i32>,
    /// 会话 op-token，证明调用方对本次写做了再授权。服务层按 `idcl.script.write` scope 消费一次。
    pub op_token: String,
}

/// 删除脚本请求体，携带 op-token。DELETE 无自然请求体字段，与资产/IAM 删除模式一致。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteScriptRequest {
    pub op_token: String,
}

/// 试运行脚本请求：以给定源码 + 能力 + 事件参数（JSON）在 MockHost 上干跑一次，返回日志/通知/
/// 错误，不触碰真实数据库与外发件箱。用于编辑器"测试"按钮。携带 op-token 防滥用。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TestScriptRequest {
    pub source_text: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub handler_function: String,
    #[serde(default)]
    pub event_json: Option<serde_json::Value>,
    pub op_token: String,
}

/// 试运行结果视图：记录 MockHost 捕获的副作用与最终状态，供前端展示。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TestScriptResult {
    pub ok: bool,
    pub logs: Vec<String>,
    pub notifies: Vec<String>,
    pub db_writes: Vec<String>,
    pub instructions_used: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 系统事件：在进程内事件总线（`broadcast`）上流转，供 IDCL 事件调度器消费并触发订阅脚本。
/// `event_type` 命中受支持事件白名单（如 `snmp.alert.raised`）；`payload` 为事件负载 JSON，
/// 调度器转成 `Record` 注入处理器首参。生产者（如 SNMP alerter）发布，调度器订阅——绝不由脚本伪造。
#[derive(Debug, Clone)]
pub struct IdclEvent {
    pub tenant_id: uuid::Uuid,
    pub event_type: String,
    pub payload: serde_json::Value,
}

impl IdclEvent {
    /// 构造一个事件。`payload` 应为对象型 JSON（转成 Record）；非对象负载在调度器侧退化为对应 Value。
    pub fn new(
        tenant_id: uuid::Uuid,
        event_type: impl Into<String>,
        payload: serde_json::Value,
    ) -> Self {
        Self {
            tenant_id,
            event_type: event_type.into(),
            payload,
        }
    }
}

/// 任务日志只读取执行器已经落库的事件运行结果，查询参数不能指定租户。
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunPageQuery {
    pub page: i64,
    pub size: i64,
    pub script_id: Option<String>,
    pub keyword: Option<String>,
    pub status: Option<String>,
    pub start: Option<i64>,
    pub end: Option<i64>,
}

impl RunPageQuery {
    pub fn validate(&self) -> Result<(), crate::error::AppError> {
        if !(1..=1_000_000).contains(&self.page)
            || !(1..=100).contains(&self.size)
            || self.script_id.as_ref().is_some_and(|v| v.len() > 64)
            || self.keyword.as_ref().is_some_and(|v| v.len() > 256)
            || !matches!(
                self.status.as_deref(),
                None | Some("success" | "failed" | "timeout" | "running" | "revoked")
            )
            || self.start.zip(self.end).is_some_and(|(a, b)| a > b)
        {
            return Err(crate::error::AppError::BadRequest(
                "任务日志筛选参数无效".into(),
            ));
        }
        Ok(())
    }
}

/// 只允许按名称、事件与实际启用状态筛选；租户归属由执行器会话决定。
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BindingPageQuery {
    pub page: i64,
    pub size: i64,
    pub keyword: Option<String>,
    pub event: Option<String>,
    pub enabled: Option<bool>,
}

impl BindingPageQuery {
    pub fn validate(&self) -> Result<(), crate::error::AppError> {
        if !(1..=1_000_000).contains(&self.page)
            || !(1..=100).contains(&self.size)
            || self.keyword.as_ref().is_some_and(|v| v.len() > 256)
            || self.event.as_ref().is_some_and(|v| v.len() > 128)
        {
            return Err(crate::error::AppError::BadRequest(
                "事件任务筛选参数无效".into(),
            ));
        }
        Ok(())
    }
}
