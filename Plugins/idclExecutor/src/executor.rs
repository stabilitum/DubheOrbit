//! IDCL-Executor 独立执行面实现。
//!
//! 外部 interface 只有受限 Unix socket。执行面独占 `adms_idcl`、脚本编译/解释器、沙箱 SQL、
//! 审计与执行统计；RDaemon 只提交已授权的控制请求和系统事件。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::Sha256;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::domain::idcl::{
    IdclAuditView, IdclEventBindingView, IdclScriptRecord, IdclScriptView, TestScriptResult,
};
use crate::error::AppError;
use crate::idcl::Value;
use crate::idcl::ast::{Decl, Program};
use crate::idcl::capability::{Capability, CapabilitySet};
use crate::idcl::interpreter::{Budget, Interpreter};
use crate::infrastructure::database::DatabaseStore;
use crate::ipc_signing::canonical_json_bytes;
use crate::plugin::notification_executor::{DeliveryIntent, NotificationExecutorClient};
use crate::repository::idcl::{
    IdclAuditRepository, IdclAuditWriteValues, IdclNotificationOutboxRepository,
    IdclRunStatsRepository, IdclRunStatsWriteValues, IdclScriptRepository, IdclScriptWriteValues,
    IdclTenantStore, is_safe_sandbox_table,
};
use crate::service::idcl_engine::{CollectingHost, SandboxHost};

#[path = "../../AnsibleRunner/src/runner.rs"]
mod ansible;

type HmacSha256 = Hmac<Sha256>;

const SOCKET_PATH: &str = "/run/devicemanage/idcl-executor/control.sock";
const SOCKET_GROUP: &str = "adms-idcl-client";
const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CLOCK_SKEW_SECONDS: i64 = 30;
const MAX_REQUEST_TTL_SECONDS: i64 = 330;
const MAX_NAME_BYTES: usize = 255;
const MAX_SOURCE_BYTES: usize = 64 * 1024;
const MAX_ID_BYTES: usize = 64;
const MAX_EVENT_BINDINGS: usize = 32;
const MIN_BUDGET: i32 = 1_000;
const MAX_BUDGET: i32 = 10_000_000;
const DEFAULT_BUDGET: i32 = 100_000;
const MIN_TIMEOUT_SECONDS: i32 = 1;
const MAX_TIMEOUT_SECONDS: i32 = 300;
const DEFAULT_TIMEOUT_SECONDS: i32 = 30;
const MIN_MEMORY_MB: i32 = 8;
const MAX_MEMORY_MB: i32 = 512;
const DEFAULT_MEMORY_MB: i32 = 64;
const TEST_RUN_BUDGET: usize = 100_000;
const AUDIT_LIST_LIMIT: i64 = 200;
const AUDIT_RETENTION_DAYS: i64 = 30;
const MILLIS_PER_DAY: i64 = 24 * 60 * 60 * 1000;
const DB_MAX_ROWS: i64 = 1000;
const DB_MAX_CALLS: u64 = 64;
const MAX_CONCURRENT_RUNS: usize = 8;

static EXECUTOR_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

const SUPPORTED_EVENT_TYPES: &[&str] = &[
    "snmp.alert.raised",
    "snmp.alert.cleared",
    "device.online",
    "device.offline",
    "user.login",
    "asset.changed",
];
const TIMER_TYPES: &[&str] = &["timer.10m", "timer.hourly", "timer.daily"];

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    server: ServerConfig,
    security: SecurityConfig,
    database: DatabaseConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServerConfig {
    socket_path: String,
    allowed_users: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecurityConfig {
    caller_secrets: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DatabaseConfig {
    url: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tenant_id: Option<Uuid>,
    request_id: String,
    nonce: String,
    iat: i64,
    exp: i64,
    signature: String,
    action: String,
    #[serde(default)]
    arguments: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SavePayload {
    #[serde(default)]
    id: Option<String>,
    name: String,
    source_text: String,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    event_bindings: Vec<EventBindingPayload>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    instruction_budget_per_run: Option<i32>,
    #[serde(default)]
    timeout_seconds: Option<i32>,
    #[serde(default)]
    max_memory_mb: Option<i32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EventBindingPayload {
    event_type: String,
    handler_function: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TestPayload {
    source_text: String,
    #[serde(default)]
    capabilities: Vec<String>,
    handler_function: String,
    #[serde(default)]
    event_json: Option<JsonValue>,
}

struct App {
    config: Config,
    database: DatabaseStore,
    notification: NotificationExecutorClient,
    used_nonces: Mutex<HashMap<String, i64>>,
    requests: Mutex<HashMap<String, RequestState>>,
}

enum RequestState {
    InFlight {
        expires_at: i64,
        signature: String,
    },
    Completed {
        expires_at: i64,
        signature: String,
        response: JsonValue,
    },
}

enum RequestDecision {
    Execute,
    Cached(JsonValue),
    InFlight,
}

async fn check_script_schema(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT id, source_text FROM data.idcl_scripts LIMIT 0")
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn run() -> anyhow::Result<()> {
    let path = std::env::var("IDCL_EXECUTOR_CONFIG")
        .unwrap_or_else(|_| "./Plugins/idclExecutor/config/executor.json".to_string());
    let config: Config = serde_json::from_slice(&tokio::fs::read(&path).await?)
        .with_context(|| format!("读取 IDCL-Executor 配置失败：{path}"))?;
    validate_config(&config)?;
    let pool = crate::infrastructure::database::connect_executor_pool(
        &config.database.url,
        "adms_idcl",
        "adms_idcl_app",
        8,
    )
    .await
    .context("连接 adms_idcl 失败")?;
    check_script_schema(&pool)
        .await
        .context("adms_idcl schema 未初始化")?;
    let notification = NotificationExecutorClient::from_environment()
        .map_err(|error| anyhow!("读取 IDCL 通知执行面凭据失败：{error}"))?;
    let app = Arc::new(App {
        config,
        database: DatabaseStore::from_pool(pool),
        notification,
        used_nonces: Mutex::new(HashMap::new()),
        requests: Mutex::new(HashMap::new()),
    });
    tokio::spawn(notification_dispatch_loop(Arc::clone(&app)));
    serve(app).await
}

fn default_true() -> bool {
    true
}

fn validate_config(config: &Config) -> anyhow::Result<()> {
    if config.server.socket_path != SOCKET_PATH
        || config.server.allowed_users != ["adms-rdaemon".to_string()]
        || config.security.caller_secrets.len() != 1
        || config
            .security
            .caller_secrets
            .get("adms-rdaemon")
            .is_none_or(|secret| {
                secret.len() < 32 || secret.bytes().any(|byte| byte.is_ascii_whitespace())
            })
    {
        bail!("IDCL-Executor IPC 配置不在固定 allowlist");
    }
    let url = url::Url::parse(&config.database.url).context("IDCL 数据库 URL 非法")?;
    if url.scheme() != "postgres"
        || url.host_str() != Some("127.0.0.1")
        || url.port_or_known_default() != Some(5432)
        || url.path() != "/adms_idcl"
        || url.username() != "adms_idcl_app"
    {
        bail!("IDCL-Executor 只允许连接固定本地 adms_idcl 数据库");
    }
    Ok(())
}

async fn serve(app: Arc<App>) -> anyhow::Result<()> {
    let path = Path::new(&app.config.server.socket_path);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if tokio::fs::try_exists(path).await? {
        let metadata = tokio::fs::symlink_metadata(path).await?;
        if !is_socket(&metadata) {
            bail!("IDCL-Executor socket 路径存在且不是 Unix socket");
        }
        tokio::fs::remove_file(path).await?;
    }
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    set_socket_mode(path)?;
    tracing::info!(socket_path = %path.display(), "IDCL-Executor 控制 socket 已就绪");
    loop {
        let (stream, _) = listener.accept().await?;
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            if let Err(error) = handle_connection(app, stream).await {
                tracing::warn!(
                    error_kind = "idcl_request",
                    "IDCL-Executor 请求失败：{error}"
                );
            }
        });
    }
}

#[cfg(unix)]
fn is_socket(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    metadata.file_type().is_socket()
}

#[cfg(not(unix))]
fn is_socket(_metadata: &std::fs::Metadata) -> bool {
    false
}

async fn handle_connection(app: Arc<App>, stream: UnixStream) -> anyhow::Result<()> {
    #[cfg(unix)]
    let caller = resolve_caller(&app.config, &stream)?;
    #[cfg(not(unix))]
    let caller = "unsupported".to_string();
    let reader = BufReader::new(stream);
    let mut limited = reader.take((MAX_LINE_BYTES + 1) as u64);
    let mut line = Vec::new();
    limited.read_until(b'\n', &mut line).await?;
    let stream = limited.into_inner().into_inner();
    if line.is_empty() || line.len() > MAX_LINE_BYTES || line.last() != Some(&b'\n') {
        return write_response(stream, json!({"ok": false, "error": "invalid_request"})).await;
    }
    let request: Request = match serde_json::from_slice(&line) {
        Ok(request) => request,
        Err(_) => {
            return write_response(stream, json!({"ok": false, "error": "invalid_request"})).await;
        }
    };
    let response = match respond_to_request(&app, &request, &caller).await {
        Ok(response) => response,
        Err(_) => {
            tracing::warn!(error_kind = "idcl_ipc_auth", request_id = %request.request_id, "控制脚本请求认证失败");
            json!({"ok": false, "error": "unauthorized"})
        }
    };
    write_response(stream, response).await
}

async fn write_response(mut stream: UnixStream, response: JsonValue) -> anyhow::Result<()> {
    let mut body = serde_json::to_vec(&response)?;
    body.push(b'\n');
    stream.write_all(&body).await?;
    Ok(())
}

async fn respond_to_request(
    app: &App,
    request: &Request,
    caller: &str,
) -> anyhow::Result<JsonValue> {
    match verify_request(app, request, caller).await? {
        RequestDecision::Cached(response) => Ok(response),
        RequestDecision::Execute => {
            let response = dispatch(app, request).await;
            finish_request(app, request, response.clone()).await;
            Ok(response)
        }
        RequestDecision::InFlight => Ok(json!({"ok": false, "error": "conflict"})),
    }
}

async fn verify_request(
    app: &App,
    request: &Request,
    caller: &str,
) -> anyhow::Result<RequestDecision> {
    let now = now_seconds();
    if request.request_id.len() < 8
        || request.request_id.len() > 128
        || !request
            .request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        || request.nonce.len() < 16
        || request.nonce.len() > 128
        || request.exp <= request.iat
        || request.exp <= now
        || request.exp - request.iat > MAX_REQUEST_TTL_SECONDS
        || request.iat > now + MAX_CLOCK_SKEW_SECONDS
    {
        bail!("请求时间窗非法");
    }
    let mut unsigned = serde_json::to_value(request)?;
    unsigned
        .as_object_mut()
        .ok_or_else(|| anyhow!("请求结构非法"))?
        .remove("signature");
    let secret = app
        .config
        .security
        .caller_secrets
        .get(caller)
        .ok_or_else(|| anyhow!("调用方没有签名凭据"))?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())?;
    mac.update(&canonical_json_bytes(&unsigned)?);
    let provided = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&request.signature)?;
    mac.verify_slice(&provided)
        .map_err(|_| anyhow!("签名不匹配"))?;
    let mut requests = app.requests.lock().await;
    requests.retain(|_, state| match state {
        RequestState::InFlight { expires_at, .. } | RequestState::Completed { expires_at, .. } => {
            *expires_at > now
        }
    });
    if let Some(state) = requests.get(&request.request_id) {
        return match state {
            RequestState::InFlight { signature, .. } if signature == &request.signature => {
                Ok(RequestDecision::InFlight)
            }
            RequestState::Completed {
                signature,
                response,
                ..
            } if signature == &request.signature => Ok(RequestDecision::Cached(response.clone())),
            _ => bail!("request ID 已绑定其他请求"),
        };
    }
    let mut nonces = app.used_nonces.lock().await;
    nonces.retain(|_, expiry| *expiry > now);
    if nonces.insert(request.nonce.clone(), request.exp).is_some() {
        bail!("nonce 重放");
    }
    requests.insert(
        request.request_id.clone(),
        RequestState::InFlight {
            expires_at: request.exp,
            signature: request.signature.clone(),
        },
    );
    Ok(RequestDecision::Execute)
}

async fn finish_request(app: &App, request: &Request, response: JsonValue) {
    let mut requests = app.requests.lock().await;
    if matches!(
        requests.get(&request.request_id),
        Some(RequestState::InFlight { signature, .. }) if signature == &request.signature
    ) {
        requests.insert(
            request.request_id.clone(),
            RequestState::Completed {
                expires_at: request.exp,
                signature: request.signature.clone(),
                response,
            },
        );
    }
}

async fn dispatch(app: &App, request: &Request) -> JsonValue {
    match dispatch_inner(app, request).await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(error_kind = "idcl_action", action = %request.action, "IDCL action 失败：{error}");
            json!({"ok": false, "error": public_error_code(&error)})
        }
    }
}

async fn dispatch_inner(app: &App, request: &Request) -> Result<JsonValue, AppError> {
    if matches!(request.action.as_str(), "health" | "purge_expired") {
        if request.tenant_id.is_some() {
            return Err(AppError::Forbidden("系统维护请求不能绑定租户".into()));
        }
        if request.action == "health" {
            require_argument_keys(&request.arguments, &[])?;
            check_script_schema(app.database.pool()).await?;
            return Ok(json!({"ok": true}));
        }
        require_argument_keys(&request.arguments, &["now"])?;
        return purge_expired(app, request).await;
    }
    let tenant_id = request
        .tenant_id
        .ok_or_else(|| AppError::Forbidden("脚本请求缺少租户身份".into()))?;
    let store = IdclTenantStore::new(app.database.clone(), tenant_id);
    let scripts = IdclScriptRepository::new(store.clone());
    let audits = IdclAuditRepository::new(store.clone());
    match request.action.as_str() {
        "due_timers" => {
            require_argument_keys(&request.arguments, &[])?;
            Ok(json!({"ok":true,"timers":scripts.due_timers().await?}))
        }
        "claim_timer" => {
            require_argument_keys(&request.arguments, &["timer", "allowed", "decisionAt"])?;
            let timer = serde_json::from_value(request.arguments["timer"].clone())
                .map_err(|_| AppError::BadRequest("定时任务标识无效".into()))?;
            let allowed = request.arguments["allowed"]
                .as_bool()
                .ok_or_else(|| AppError::BadRequest("定时授权决定无效".into()))?;
            let decision = request.arguments["decisionAt"]
                .as_i64()
                .ok_or_else(|| AppError::BadRequest("定时授权时间无效".into()))?;
            if !(0..=5000).contains(&now_millis().saturating_sub(decision)) {
                return Err(AppError::Conflict("定时授权已过期".into()));
            }
            // 先占执行槽再认领。槽位不足时保持到期状态，下轮重新复核权限。
            let permit = if allowed {
                match execution_slots().try_acquire_owned() {
                    Ok(slot) => Some(slot),
                    Err(_) => return Ok(json!({"ok":true})),
                }
            } else {
                None
            };
            let run_id = format!("idclrun-{}", Uuid::new_v4());
            if let Some((script, handler, event)) = scripts
                .claim_timer(&timer, allowed, &run_id, decision)
                .await?
            {
                execute_binding(
                    app,
                    &store,
                    tenant_id,
                    &script,
                    &[handler],
                    &event,
                    &json!({"dueAt":timer.due}),
                    Some((run_id, permit.ok_or(AppError::Internal)?)),
                )
                .await?;
            }
            Ok(json!({"ok":true}))
        }
        "list_bindings" => {
            require_argument_keys(&request.arguments, &["query"])?;
            let query =
                serde_json::from_value(request.arguments.get("query").cloned().unwrap_or_default())
                    .map_err(|_| AppError::BadRequest("事件任务筛选参数无效".into()))?;
            let page = scripts.binding_page(&query).await?;
            Ok(json!({"ok": true, "page": page}))
        }
        "list_runs" => {
            require_argument_keys(&request.arguments, &["query"])?;
            let query =
                serde_json::from_value(request.arguments.get("query").cloned().unwrap_or_default())
                    .map_err(|_| AppError::BadRequest("任务日志筛选参数无效".into()))?;
            let page = IdclRunStatsRepository::new(store).page(&query).await?;
            Ok(json!({"ok": true, "page": page}))
        }
        "list_scripts" => {
            require_argument_keys(&request.arguments, &[])?;
            let mut views = Vec::new();
            for record in scripts.list_scripts().await? {
                views.push(to_view(record, Vec::new()));
            }
            Ok(json!({"ok": true, "scripts": views}))
        }
        "get_script" => {
            require_argument_keys(&request.arguments, &["id"])?;
            let id = required_string(&request.arguments, "id", MAX_ID_BYTES)?;
            let record = scripts
                .find_script_by_id(&id)
                .await?
                .ok_or_else(|| AppError::NotFound("脚本不存在".to_string()))?;
            let bindings = scripts
                .list_bindings_for_script(&id)
                .await?
                .into_iter()
                .map(Into::into)
                .collect();
            Ok(json!({"ok": true, "script": to_view(record, bindings)}))
        }
        "list_audits" => {
            require_argument_keys(&request.arguments, &["scriptId"])?;
            let id = required_string(&request.arguments, "scriptId", MAX_ID_BYTES)?;
            let views: Vec<IdclAuditView> = audits
                .list_recent_for_script(&id, AUDIT_LIST_LIMIT)
                .await?
                .into_iter()
                .map(Into::into)
                .collect();
            Ok(json!({"ok": true, "audits": views}))
        }
        "set_idcl_scripts_status" => {
            require_argument_keys(&request.arguments, &["id", "enabled"])?;
            let id = required_string(&request.arguments, "id", MAX_ID_BYTES)?;
            let id = required_identifier(&id, "id")?;
            let enabled = request
                .arguments
                .get("enabled")
                .and_then(|value| value.as_bool())
                .ok_or_else(|| AppError::BadRequest("状态非法".into()))?;
            Ok(json!({"ok":true,"updated":scripts.set_status(&id, enabled, now_millis()).await?}))
        }
        "save_script" => {
            require_argument_keys(&request.arguments, &["createdBy", "request"])?;
            save_script(request, scripts).await
        }
        "delete_script" => {
            require_argument_keys(&request.arguments, &["id"])?;
            delete_script(request, scripts).await
        }
        "test_script" => {
            require_argument_keys(&request.arguments, &["request"])?;
            test_script(request).await
        }
        "run_event" => {
            require_argument_keys(&request.arguments, &["eventType", "payload"])?;
            run_event(app, request, tenant_id, store).await
        }
        _ => Err(AppError::BadRequest("不支持的 IDCL action".to_string())),
    }
}

fn require_argument_keys(
    arguments: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
) -> Result<(), AppError> {
    if arguments.len() != allowed.len()
        || arguments.keys().any(|key| !allowed.contains(&key.as_str()))
    {
        return Err(AppError::BadRequest("IDCL action 参数集合非法".to_string()));
    }
    Ok(())
}

fn public_error_code(error: &AppError) -> &'static str {
    match error {
        AppError::BadRequest(_) => "invalid_request",
        AppError::NotFound(_) => "not_found",
        AppError::Conflict(_) => "conflict",
        AppError::Unauthorized | AppError::Forbidden(_) => "forbidden",
        _ => "internal_error",
    }
}

fn required_string(
    values: &BTreeMap<String, JsonValue>,
    key: &str,
    max_bytes: usize,
) -> Result<String, AppError> {
    let value = values
        .get(key)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= max_bytes)
        .ok_or_else(|| AppError::BadRequest(format!("{key} 非法")))?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(AppError::BadRequest(format!("{key} 非法")));
    }
    Ok(value.to_string())
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

struct ValidatedScript {
    id: String,
    name: String,
    source_text: String,
    sandbox_table_name: String,
    capabilities: Vec<String>,
    bindings: Vec<(String, String, bool)>,
    enabled: bool,
    instruction_budget_per_run: i32,
    timeout_seconds: i32,
    max_memory_mb: i32,
}

async fn save_script(
    request: &Request,
    scripts: IdclScriptRepository,
) -> Result<JsonValue, AppError> {
    let payload: SavePayload = serde_json::from_value(
        request
            .arguments
            .get("request")
            .cloned()
            .ok_or_else(|| AppError::BadRequest("request 缺失".to_string()))?,
    )
    .map_err(|_| AppError::BadRequest("脚本请求格式非法".to_string()))?;
    let created_by = required_string(&request.arguments, "createdBy", MAX_ID_BYTES)?;
    let requested_id = payload
        .id
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .map(|value| required_identifier(value, "id"))
        .transpose()?;
    let existing = match requested_id.as_deref() {
        Some(id) => Some(
            scripts
                .find_script_by_id(id)
                .await?
                .ok_or_else(|| AppError::NotFound("脚本不存在".to_string()))?
                .sandbox_table_name,
        ),
        None => None,
    };
    let validated = validate_save_payload(&payload, existing)?;
    let now = now_millis();
    let mut transaction = scripts.begin().await?;
    let values = IdclScriptWriteValues {
        id: &validated.id,
        name: &validated.name,
        source_text: &validated.source_text,
        sandbox_table_name: &validated.sandbox_table_name,
        capabilities: &validated.capabilities,
        enabled: validated.enabled,
        instruction_budget_per_run: validated.instruction_budget_per_run,
        timeout_seconds: validated.timeout_seconds,
        max_memory_mb: validated.max_memory_mb,
        now_epoch_millis: now,
        created_by: &created_by,
    };
    let record = scripts.upsert_script(&mut transaction, &values).await?;
    scripts
        .replace_event_bindings(
            &mut transaction,
            &validated.id,
            &validated.bindings,
            &created_by,
        )
        .await?;
    transaction
        .commit()
        .await
        .map_err(|error| AppError::Database(format!("提交 IDCL 脚本事务失败：{error}")))?;
    let bindings = validated
        .bindings
        .into_iter()
        .map(
            |(event_type, handler_function, enabled)| IdclEventBindingView {
                event_type,
                handler_function,
                enabled,
            },
        )
        .collect();
    Ok(json!({"ok": true, "script": to_view(record, bindings)}))
}

async fn delete_script(
    request: &Request,
    scripts: IdclScriptRepository,
) -> Result<JsonValue, AppError> {
    let id = required_string(&request.arguments, "id", MAX_ID_BYTES)?;
    let mut transaction = scripts.begin().await?;
    if !scripts.delete_script(&mut transaction, &id).await? {
        transaction.rollback().await.ok();
        return Err(AppError::NotFound("脚本不存在".to_string()));
    }
    transaction
        .commit()
        .await
        .map_err(|error| AppError::Database(format!("提交 IDCL 删除事务失败：{error}")))?;
    Ok(json!({"ok": true, "deleted": true}))
}

async fn test_script(request: &Request) -> Result<JsonValue, AppError> {
    let payload: TestPayload = serde_json::from_value(
        request
            .arguments
            .get("request")
            .cloned()
            .ok_or_else(|| AppError::BadRequest("request 缺失".to_string()))?,
    )
    .map_err(|_| AppError::BadRequest("试运行请求格式非法".to_string()))?;
    let source = required_multiline(&payload.source_text, "sourceText", MAX_SOURCE_BYTES)?;
    let handler = required_identifier(&payload.handler_function, "handlerFunction")?;
    if ansible::selected(&source) {
        if handler != "main" || !payload.capabilities.is_empty() {
            return Err(AppError::BadRequest(
                "Ansible 仅支持 main 处理器，不使用 IDCL 能力".into(),
            ));
        }
        let result = ansible::run(
            &source,
            payload.event_json.as_ref().unwrap_or(&JsonValue::Null),
            30,
            384,
        )
        .await;
        return Ok(json!({"ok":true,"result":result}));
    }
    let program = compile_source(&source)?;
    let capabilities = normalize_capabilities(&payload.capabilities)?;
    let event_arg = payload
        .event_json
        .as_ref()
        .map(Value::from_json)
        .unwrap_or(Value::Null);
    let mut host = CollectingHost::default();
    let outcome = {
        let mut interpreter = match Interpreter::new(
            &program,
            Budget::new(TEST_RUN_BUDGET),
            CapabilitySet::from_strings(&capabilities),
            &mut host,
        ) {
            Ok(interpreter) => interpreter,
            Err(error) => {
                return Ok(json!({"ok": true, "result": test_failure(host, 0, error.message)}));
            }
        };
        match interpreter.run_event(&handler, event_arg) {
            Ok(()) => Ok(interpreter.budget_used() as u64),
            Err(error) => Err((interpreter.budget_used() as u64, error.message)),
        }
    };
    let result = match outcome {
        Ok(instructions_used) => TestScriptResult {
            ok: true,
            logs: host.logs.iter().map(format_log).collect(),
            notifies: host.notifies.iter().map(format_notify).collect(),
            db_writes: host.db_writes.clone(),
            instructions_used,
            error: None,
        },
        Err((instructions_used, error)) => test_failure(host, instructions_used, error),
    };
    Ok(json!({"ok": true, "result": result}))
}

fn validate_save_payload(
    payload: &SavePayload,
    existing_sandbox: Option<String>,
) -> Result<ValidatedScript, AppError> {
    let name = required_single_line(&payload.name, "name", MAX_NAME_BYTES)?;
    let source_text = required_multiline(&payload.source_text, "sourceText", MAX_SOURCE_BYTES)?;
    let handlers = if ansible::selected(&source_text) {
        ansible::prepare(&source_text, &JsonValue::Null)?;
        if !payload.capabilities.is_empty()
            || payload.max_memory_mb.unwrap_or(DEFAULT_MEMORY_MB) < 192
        {
            return Err(AppError::BadRequest(
                "Ansible 不使用 IDCL 能力且内存必须至少 192 MiB".into(),
            ));
        }
        BTreeSet::from(["main".to_owned()])
    } else {
        event_handler_names(&compile_source(&source_text)?)
    };
    let capabilities = normalize_capabilities(&payload.capabilities)?;
    if payload.event_bindings.len() > MAX_EVENT_BINDINGS {
        return Err(AppError::BadRequest("事件绑定数量超过上限".to_string()));
    }
    let mut bindings = Vec::with_capacity(payload.event_bindings.len());
    let mut seen = BTreeSet::new();
    for binding in &payload.event_bindings {
        let event_type = binding.event_type.trim();
        if !(SUPPORTED_EVENT_TYPES.contains(&event_type) || TIMER_TYPES.contains(&event_type))
            || !handlers.contains(binding.handler_function.trim())
        {
            return Err(AppError::BadRequest(
                "事件绑定不受支持或处理器未声明".to_string(),
            ));
        }
        let pair = (
            event_type.to_string(),
            binding.handler_function.trim().to_string(),
        );
        if !seen.insert(pair.clone()) {
            return Err(AppError::BadRequest("重复的事件绑定".to_string()));
        }
        bindings.push((pair.0, pair.1, binding.enabled));
    }
    Ok(ValidatedScript {
        id: payload
            .id
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(|value| required_identifier(value, "id"))
            .transpose()?
            .unwrap_or_else(|| format!("idcl-{}", Uuid::new_v4())),
        name,
        source_text,
        sandbox_table_name: existing_sandbox
            .unwrap_or_else(|| format!("script_{}", Uuid::new_v4().simple())),
        capabilities,
        bindings,
        enabled: payload.enabled.unwrap_or(true),
        instruction_budget_per_run: validate_range(
            payload.instruction_budget_per_run,
            DEFAULT_BUDGET,
            MIN_BUDGET,
            MAX_BUDGET,
            "instructionBudgetPerRun",
        )?,
        timeout_seconds: validate_range(
            payload.timeout_seconds,
            DEFAULT_TIMEOUT_SECONDS,
            MIN_TIMEOUT_SECONDS,
            MAX_TIMEOUT_SECONDS,
            "timeoutSeconds",
        )?,
        max_memory_mb: validate_range(
            payload.max_memory_mb,
            DEFAULT_MEMORY_MB,
            MIN_MEMORY_MB,
            MAX_MEMORY_MB,
            "maxMemoryMb",
        )?,
    })
}

fn compile_source(source: &str) -> Result<Program, AppError> {
    crate::idcl::compile(source)
        .map_err(|error| AppError::BadRequest(format!("脚本编译失败：{}", error.message)))
}

fn event_handler_names(program: &Program) -> BTreeSet<String> {
    program
        .decls
        .iter()
        .filter_map(|decl| match decl {
            Decl::Event(function) => Some(function.name.clone()),
            _ => None,
        })
        .collect()
}

fn normalize_capabilities(raw: &[String]) -> Result<Vec<String>, AppError> {
    let mut normalized = BTreeSet::new();
    for item in raw {
        let capability = Capability::from_str(item)
            .ok_or_else(|| AppError::BadRequest("未知 IDCL 能力".to_string()))?;
        if !capability.is_available() {
            return Err(AppError::BadRequest(
                "高风险或未实现 IDCL 能力默认关闭".to_string(),
            ));
        }
        normalized.insert(capability.as_str().to_string());
    }
    Ok(normalized.into_iter().collect())
}

fn validate_range(
    value: Option<i32>,
    default: i32,
    min: i32,
    max: i32,
    field: &str,
) -> Result<i32, AppError> {
    let value = value.unwrap_or(default);
    if (min..=max).contains(&value) {
        Ok(value)
    } else {
        Err(AppError::BadRequest(format!("{field} 超出允许范围")))
    }
}

fn required_single_line(raw: &str, field: &str, max: usize) -> Result<String, AppError> {
    let value = raw.trim();
    if value.is_empty() || value.len() > max || value.contains(['\r', '\n']) {
        return Err(AppError::BadRequest(format!("{field} 非法")));
    }
    Ok(value.to_string())
}

fn required_multiline(raw: &str, field: &str, max: usize) -> Result<String, AppError> {
    if raw.trim().is_empty() || raw.len() > max || raw.contains('\0') {
        return Err(AppError::BadRequest(format!("{field} 非法")));
    }
    Ok(raw.replace("\r\n", "\n"))
}

fn required_identifier(raw: &str, field: &str) -> Result<String, AppError> {
    let value = required_single_line(raw, field, MAX_ID_BYTES)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(AppError::BadRequest(format!("{field} 非法")));
    }
    Ok(value)
}

fn test_failure(host: CollectingHost, instructions_used: u64, error: String) -> TestScriptResult {
    TestScriptResult {
        ok: false,
        logs: host.logs.iter().map(format_log).collect(),
        notifies: host.notifies.iter().map(format_notify).collect(),
        db_writes: host.db_writes,
        instructions_used,
        error: Some(error),
    }
}

fn format_log(log: &crate::service::idcl_engine::BufferedLog) -> String {
    format!("[{}] {}", log.level, log.message)
}

fn format_notify(notify: &crate::service::idcl_engine::BufferedNotify) -> String {
    format!("{} -> {}: {}", notify.kind, notify.target, notify.detail)
}

fn to_view(record: IdclScriptRecord, event_bindings: Vec<IdclEventBindingView>) -> IdclScriptView {
    IdclScriptView {
        id: record.id,
        name: record.name,
        source_text: record.source_text,
        sandbox_table_name: record.sandbox_table_name,
        capabilities: record.capabilities,
        enabled: record.enabled,
        instruction_budget_per_run: record.instruction_budget_per_run,
        timeout_seconds: record.timeout_seconds,
        max_memory_mb: record.max_memory_mb,
        event_bindings,
        created_at: record.created_at,
        updated_at: record.updated_at,
        created_by: record.created_by,
    }
}

async fn run_event(
    app: &App,
    request: &Request,
    tenant_id: Uuid,
    store: IdclTenantStore,
) -> Result<JsonValue, AppError> {
    let event_type = required_single_line(
        request
            .arguments
            .get("eventType")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| AppError::BadRequest("eventType 缺失".to_string()))?,
        "eventType",
        128,
    )?;
    if !SUPPORTED_EVENT_TYPES.contains(&event_type.as_str()) {
        return Err(AppError::BadRequest("不支持的系统事件".to_string()));
    }
    let payload = request
        .arguments
        .get("payload")
        .cloned()
        .unwrap_or(JsonValue::Null);
    let scripts = IdclScriptRepository::new(store.clone());
    let bindings = scripts.list_enabled_bindings_for_event(&event_type).await?;
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for binding in bindings {
        grouped
            .entry(binding.script_id)
            .or_default()
            .push(binding.handler_function);
    }
    let mut ran = 0u64;
    for (script_id, handlers) in grouped {
        let Some(script) = scripts.find_script_by_id(&script_id).await? else {
            continue;
        };
        if !script.enabled {
            continue;
        }
        if execute_binding(
            app,
            &store,
            tenant_id,
            &script,
            &handlers,
            &event_type,
            &payload,
            None,
        )
        .await?
        {
            ran = ran.saturating_add(1);
        }
    }
    Ok(json!({"ok": true, "ran": ran}))
}

#[allow(clippy::too_many_arguments)]
async fn execute_binding(
    app: &App,
    store: &IdclTenantStore,
    tenant_id: Uuid,
    script: &IdclScriptRecord,
    handlers: &[String],
    event_type: &str,
    payload: &JsonValue,
    timer_run: Option<(String, OwnedSemaphorePermit)>,
) -> Result<bool, AppError> {
    let audits = IdclAuditRepository::new(store.clone());
    let stats = IdclRunStatsRepository::new(store.clone());
    let timed = timer_run.is_some();
    let script_id = &script.id;
    let started_at = now_millis();
    let (run_id, permit) = match timer_run {
        Some(pair) => pair,
        None => (
            format!("idclrun-{}", Uuid::new_v4()),
            execution_slots()
                .acquire_owned()
                .await
                .map_err(|_| AppError::Internal)?,
        ),
    };
    let mut outcome = execute_script(
        app.database.pool().clone(),
        tenant_id,
        script.sandbox_table_name.clone(),
        &script.source_text,
        &script.capabilities,
        script.instruction_budget_per_run,
        script.timeout_seconds,
        script.max_memory_mb,
        handlers,
        payload,
        permit,
    )
    .await;
    if outcome.ok
        && let Err(error) = enqueue_notifications(
            store.clone(),
            script_id,
            &run_id,
            event_type,
            &outcome.notifies,
        )
        .await
    {
        outcome.ok = false;
        outcome.error = Some(format!("通知外发件箱写入失败：{error}"));
    }
    let finished_at = now_millis();
    let status = if outcome.ok {
        "success"
    } else if outcome.timed_out {
        "timeout"
    } else {
        "failed"
    };
    let values = IdclRunStatsWriteValues {
        run_id: &run_id,
        script_id,
        event_type,
        started_at,
        finished_at,
        instructions_executed: outcome.instructions_used,
        status,
        error_message: outcome.error.as_deref(),
    };
    if timed {
        stats.finish_timer(&values).await?;
    } else if let Err(error) = stats.insert_stats(&values).await {
        tracing::warn!(
            error_kind = "idcl_run_stats",
            "IDCL 执行统计写入失败：{error}"
        );
    }
    flush_audit(&audits, script_id, &run_id, event_type, &outcome).await;
    Ok(outcome.ok)
}

struct RunOutcome {
    logs: Vec<(String, String)>,
    notifies: Vec<(String, String, String)>,
    db_writes: Vec<String>,
    instructions_used: i32,
    ok: bool,
    timed_out: bool,
    error: Option<String>,
}

fn execution_slots() -> Arc<Semaphore> {
    EXECUTOR_SEMAPHORE
        .get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_RUNS)))
        .clone()
}

#[allow(clippy::too_many_arguments)]
async fn execute_script(
    pool: sqlx::PgPool,
    tenant_id: Uuid,
    sandbox_id: String,
    source: &str,
    capabilities: &[String],
    budget: i32,
    timeout_seconds: i32,
    max_memory_mb: i32,
    handlers: &[String],
    event: &JsonValue,
    permit: OwnedSemaphorePermit,
) -> RunOutcome {
    if !is_safe_sandbox_table(&sandbox_id) {
        return RunOutcome {
            logs: Vec::new(),
            notifies: Vec::new(),
            db_writes: Vec::new(),
            instructions_used: 0,
            ok: false,
            timed_out: false,
            error: Some("沙箱标识损坏，拒绝执行".to_string()),
        };
    }
    if ansible::selected(source) {
        let result = ansible::run(source, event, timeout_seconds, max_memory_mb).await;
        return RunOutcome {
            logs: result
                .logs
                .into_iter()
                .map(|msg| ("info".to_owned(), msg))
                .collect(),
            notifies: vec![],
            db_writes: vec![],
            instructions_used: result.instructions_used as i32,
            ok: result.ok,
            timed_out: result.error.as_deref() == Some("Ansible 运行超时"),
            error: result.error,
        };
    }
    let event = Value::from_json(event);
    let program = match crate::idcl::compile(source) {
        Ok(program) => program,
        Err(error) => {
            return RunOutcome {
                logs: Vec::new(),
                notifies: Vec::new(),
                db_writes: Vec::new(),
                instructions_used: 0,
                ok: false,
                timed_out: false,
                error: Some(format!("脚本编译失败：{}", error.message)),
            };
        }
    };
    let capabilities = CapabilitySet::from_strings(capabilities);
    let owned_handlers = handlers.to_vec();
    let handle = tokio::runtime::Handle::current();
    let cancellation = Arc::new(AtomicBool::new(false));
    let cancellation_for_task = Arc::clone(&cancellation);
    let mut task = tokio::task::spawn_blocking(move || {
        // Permit 生命周期覆盖整个 blocking worker；超时后若 worker 未退出，
        // 仍会占住槽位，避免无限制地堆积不可终止线程。
        let _permit = permit;
        let mut host = SandboxHost::new(
            pool,
            handle,
            (tenant_id, sandbox_id),
            DB_MAX_ROWS,
            timeout_seconds.max(1) as u64 * 1_000,
            (max_memory_mb.max(MIN_MEMORY_MB) as usize).saturating_mul(1024 * 1024),
            DB_MAX_CALLS,
        );
        let mut interpreter = match Interpreter::new(
            &program,
            Budget::with_cancellation(budget.max(1) as usize, Arc::clone(&cancellation_for_task)),
            capabilities,
            &mut host,
        ) {
            Ok(interpreter) => interpreter,
            Err(error) => {
                return RunOutcome {
                    logs: Vec::new(),
                    notifies: Vec::new(),
                    db_writes: Vec::new(),
                    instructions_used: 0,
                    ok: false,
                    timed_out: false,
                    error: Some(error.message),
                };
            }
        };
        let mut error = None;
        for handler in owned_handlers {
            if let Err(run_error) = interpreter.run_event(&handler, event.clone()) {
                error = Some(format!(
                    "处理器 '{handler}' 执行失败：{}",
                    run_error.message
                ));
                break;
            }
        }
        let instructions_used = interpreter.budget_used().min(i32::MAX as usize) as i32;
        drop(interpreter);
        RunOutcome {
            logs: host
                .collected
                .logs
                .into_iter()
                .map(|row| (row.level, row.message))
                .collect(),
            notifies: host
                .collected
                .notifies
                .into_iter()
                .map(|row| (row.kind, row.target, row.detail))
                .collect(),
            db_writes: host.collected.db_writes,
            instructions_used,
            ok: error.is_none(),
            timed_out: false,
            error,
        }
    });
    match tokio::time::timeout(
        Duration::from_secs(timeout_seconds.max(1) as u64),
        &mut task,
    )
    .await
    {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(_)) => RunOutcome {
            logs: Vec::new(),
            notifies: Vec::new(),
            db_writes: Vec::new(),
            instructions_used: 0,
            ok: false,
            timed_out: false,
            error: Some("脚本执行线程异常终止".to_string()),
        },
        Err(_) => {
            cancellation.store(true, Ordering::Relaxed);
            match tokio::time::timeout(Duration::from_secs(2), &mut task).await {
                Ok(Ok(mut outcome)) => {
                    outcome.ok = false;
                    outcome.timed_out = true;
                    outcome.error = Some("脚本执行超过墙钟上限".to_string());
                    outcome
                }
                Ok(Err(_)) => RunOutcome {
                    logs: Vec::new(),
                    notifies: Vec::new(),
                    db_writes: Vec::new(),
                    instructions_used: 0,
                    ok: false,
                    timed_out: true,
                    error: Some("脚本执行线程在超时取消时异常终止".to_string()),
                },
                Err(_) => RunOutcome {
                    logs: Vec::new(),
                    notifies: Vec::new(),
                    db_writes: Vec::new(),
                    instructions_used: budget,
                    ok: false,
                    timed_out: true,
                    error: Some("脚本执行超过墙钟上限且未在取消宽限期内退出".to_string()),
                },
            }
        }
    }
}

async fn flush_audit(
    audits: &IdclAuditRepository,
    script_id: &str,
    run_id: &str,
    event_type: &str,
    outcome: &RunOutcome,
) {
    let now = now_millis();
    for (level, message) in &outcome.logs {
        insert_audit(
            audits,
            script_id,
            run_id,
            event_type,
            &format!("log.{level}"),
            None,
            Some(message),
            "success",
            now,
        )
        .await;
    }
    for (kind, target, detail) in &outcome.notifies {
        insert_audit(
            audits,
            script_id,
            run_id,
            event_type,
            &format!("notify.{kind}"),
            Some(target),
            Some(detail),
            "success",
            now,
        )
        .await;
    }
    for statement in &outcome.db_writes {
        insert_audit(
            audits,
            script_id,
            run_id,
            event_type,
            "db.execute",
            None,
            Some(statement),
            "success",
            now,
        )
        .await;
    }
    if let Some(error) = &outcome.error {
        insert_audit(
            audits,
            script_id,
            run_id,
            event_type,
            "run",
            None,
            Some(error),
            if outcome.timed_out {
                "timeout"
            } else {
                "failed"
            },
            now,
        )
        .await;
    }
}

async fn enqueue_notifications(
    database: IdclTenantStore,
    script_id: &str,
    run_id: &str,
    event_type: &str,
    notifications: &[(String, String, String)],
) -> Result<(), AppError> {
    let outbox = IdclNotificationOutboxRepository::new(database);
    let now = now_millis();
    for (index, (channel, target, body)) in notifications.iter().enumerate() {
        let id = format!("idcl-notify-{run_id}-{index}");
        outbox
            .enqueue(
                &id, script_id, run_id, event_type, channel, target, None, body, now,
            )
            .await?;
    }
    Ok(())
}

/// 每次只获取一页持久化租户标识；所有业务查询仍须单独设置事务租户。
async fn realm_page(app: &App, after: Option<Uuid>) -> Result<Vec<Uuid>, AppError> {
    Ok(sqlx::query_scalar("SELECT tenant_id FROM data.idcl_realms WHERE $1::uuid IS NULL OR tenant_id > $1 ORDER BY tenant_id LIMIT 32")
        .bind(after).fetch_all(app.database.pool()).await?)
}

async fn notification_dispatch_loop(app: Arc<App>) {
    let mut after = None;
    loop {
        match realm_page(&app, after).await {
            Ok(ids) => {
                after = if ids.len() == 32 {
                    ids.last().copied()
                } else {
                    None
                };
                for id in ids {
                    let outbox = IdclNotificationOutboxRepository::new(IdclTenantStore::new(
                        app.database.clone(),
                        id,
                    ));
                    if let Err(error) = deliver_pending_notifications(&app, &outbox).await {
                        tracing::warn!(
                            error_kind = "idcl_notification_dispatch",
                            "IDCL 通知外发失败：{error}"
                        );
                    }
                }
            }
            Err(error) => tracing::warn!(
                error_kind = "idcl_realm_page",
                "读取脚本通知租户失败：{error}"
            ),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn deliver_pending_notifications(
    app: &App,
    outbox: &IdclNotificationOutboxRepository,
) -> Result<(), AppError> {
    let now = now_millis();
    let rows = outbox
        .claim_due(now, now.saturating_add(30_000), 20)
        .await?;
    for row in rows {
        tracing::debug!(
            event_kind = "idcl_notification_delivery",
            script_id = %row.script_id,
            run_id = %row.run_id,
            event_type = %row.event_type,
            "处理 IDCL 通知投递"
        );
        let intent = DeliveryIntent {
            idempotency_key: &row.id,
            channel: &row.channel,
            profile: &row.profile,
            target: &row.target,
            subject: row.subject.as_deref(),
            body: &row.body,
        };
        match app.notification.send(intent).await {
            Ok(response) if response.ok => {
                let delivery_id = response.delivery_id.unwrap_or_else(|| row.id.clone());
                let _ = outbox
                    .mark_sent(&row.id, row.attempt_count, &delivery_id, now)
                    .await?;
            }
            Ok(response) => {
                let retryable = response.retryable == Some(true);
                let detail = response.error.unwrap_or_else(|| "通知投递失败".to_string());
                let _ = outbox
                    .mark_failed(
                        &row.id,
                        row.attempt_count,
                        &detail,
                        retryable,
                        notification_retry_at(now, row.attempt_count),
                        now,
                    )
                    .await?;
            }
            Err(error) => {
                let _ = outbox
                    .mark_failed(
                        &row.id,
                        row.attempt_count,
                        "通知执行面不可用",
                        true,
                        notification_retry_at(now, row.attempt_count),
                        now,
                    )
                    .await?;
                tracing::warn!(
                    error_kind = "notification_executor",
                    "IDCL 通知调用失败：{error}"
                );
            }
        }
    }
    Ok(())
}

fn notification_retry_at(now: i64, attempt_count: i32) -> i64 {
    let exponent = attempt_count.saturating_sub(1).min(8) as u32;
    now.saturating_add((1_i64 << exponent).saturating_mul(1_000).min(900_000))
}

#[allow(clippy::too_many_arguments)]
async fn insert_audit(
    audits: &IdclAuditRepository,
    script_id: &str,
    run_id: &str,
    event_type: &str,
    action: &str,
    target: Option<&str>,
    detail: Option<&str>,
    status: &str,
    executed_at: i64,
) {
    let values = IdclAuditWriteValues {
        script_id,
        run_id,
        event_type,
        action,
        target,
        detail,
        status,
        executed_at,
    };
    if let Err(error) = audits.insert_audit(&values).await {
        tracing::warn!(error_kind = "idcl_audit", "IDCL 审计写入失败：{error}");
    }
}

async fn purge_expired(app: &App, request: &Request) -> Result<JsonValue, AppError> {
    let now = request
        .arguments
        .get("now")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| AppError::BadRequest("now 非法".to_string()))?;
    let cutoff = now.saturating_sub(AUDIT_RETENTION_DAYS.saturating_mul(MILLIS_PER_DAY));
    let mut deleted = 0u64;
    let mut after = None;
    loop {
        let ids = realm_page(app, after).await?;
        if ids.is_empty() {
            break;
        }
        after = ids.last().copied();
        for id in ids {
            let store = IdclTenantStore::new(app.database.clone(), id);
            deleted = deleted
                .saturating_add(
                    IdclAuditRepository::new(store.clone())
                        .delete_older_than(cutoff)
                        .await?,
                )
                .saturating_add(
                    IdclRunStatsRepository::new(store.clone())
                        .delete_older_than(cutoff)
                        .await?,
                )
                .saturating_add(
                    IdclNotificationOutboxRepository::new(store)
                        .delete_terminal_older_than(cutoff)
                        .await?,
                );
        }
    }
    Ok(json!({"ok": true, "deleted": deleted}))
}

#[cfg(unix)]
fn resolve_caller(config: &Config, stream: &UnixStream) -> anyhow::Result<String> {
    let peer_uid = stream.peer_cred()?.uid();
    config
        .server
        .allowed_users
        .iter()
        .find(|user| resolve_uid(user).ok() == Some(peer_uid))
        .filter(|user| config.security.caller_secrets.contains_key(*user))
        .cloned()
        .ok_or_else(|| anyhow!("调用方 Unix 身份不受信任"))
}

#[cfg(unix)]
fn resolve_uid(name: &str) -> anyhow::Result<u32> {
    let value = std::ffi::CString::new(name)?;
    let entry = unsafe { libc::getpwnam(value.as_ptr()) };
    if entry.is_null() {
        bail!("系统用户不存在");
    }
    Ok(unsafe { (*entry).pw_uid })
}

#[cfg(unix)]
fn set_socket_mode(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let group = std::ffi::CString::new(SOCKET_GROUP)?;
    let entry = unsafe { libc::getgrnam(group.as_ptr()) };
    if entry.is_null() {
        bail!("IDCL socket 用户组不存在");
    }
    let value = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    if unsafe { libc::chown(value.as_ptr(), u32::MAX, (*entry).gr_gid) } != 0 {
        bail!("无法设置 IDCL socket 用户组");
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(())
}

#[cfg(test)]
mod installer_contract_tests {
    use super::*;

    const IDCL_SCHEMA: &str = include_str!("../scripts/sql/schema.postgres.sql");
    const IDCL_INIT: &str = include_str!("../scripts/sql/init.postgres.sh");

    #[test]
    fn signature_survives_typed_request_reordering_and_covers_nested_arguments() {
        let wire = json!({
            "action": "save_script",
            "tenantId": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "arguments": {"request": {"sourceText": "脚本", "name": "test"}},
            "iat": 100,
            "exp": 430,
            "nonce": "0123456789abcdef",
            "requestId": "request-1234"
        });
        let mut mac = HmacSha256::new_from_slice(b"test-signing-secret").unwrap();
        mac.update(&canonical_json_bytes(&wire).unwrap());
        let signature = mac.finalize().into_bytes();
        let mut signed = wire;
        signed["signature"] =
            JsonValue::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature));
        let request: Request = serde_json::from_value(signed).unwrap();
        let mut unsigned = serde_json::to_value(request).unwrap();
        unsigned.as_object_mut().unwrap().remove("signature");
        let mut verifier = HmacSha256::new_from_slice(b"test-signing-secret").unwrap();
        verifier.update(&canonical_json_bytes(&unsigned).unwrap());
        assert!(verifier.verify_slice(&signature).is_ok());
        let mut wrong_realm = unsigned.clone();
        wrong_realm["tenantId"] = json!(Uuid::new_v4());
        let mut verifier = HmacSha256::new_from_slice(b"test-signing-secret").unwrap();
        verifier.update(&canonical_json_bytes(&wrong_realm).unwrap());
        assert!(verifier.verify_slice(&signature).is_err());
        unsigned["arguments"]["request"]["name"] = json!("tampered");
        let mut verifier = HmacSha256::new_from_slice(b"test-signing-secret").unwrap();
        verifier.update(&canonical_json_bytes(&unsigned).unwrap());
        assert!(verifier.verify_slice(&signature).is_err());
    }

    #[test]
    fn installer_prebuilds_shared_sandbox_without_runtime_ddl_privileges() {
        assert!(IDCL_SCHEMA.contains("CREATE TABLE IF NOT EXISTS data.idcl_script_kv"));
        assert!(IDCL_SCHEMA.contains("FORCE ROW LEVEL SECURITY"));
        assert!(
            !IDCL_INIT.contains("GRANT USAGE, CREATE ON SCHEMA"),
            "IDCL 应用角色不得取得任何 schema CREATE 权限"
        );
        assert!(
            IDCL_INIT.contains("DB_OWNER=\"adms_idcl_owner\""),
            "IDCL 安装器必须使用固定无登录 owner"
        );
        assert!(!IDCL_INIT.contains("OWNER \\\"$DB_USER\\\""));
    }
}
