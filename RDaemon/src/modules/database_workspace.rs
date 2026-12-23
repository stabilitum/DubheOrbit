use crate::{
    database_catalog::{DatabasePolicy, policy},
    domain::iam::AuthorizedPrincipal,
    error::AppError,
    response::ApiResponse,
    security::audit_context,
    service::{audit::AuditService, auth::AuthService, iam::IamService, remote::RemoteService},
    state::AppState,
    time::now_epoch_millis,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixStream, unix::OwnedWriteHalf},
    sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch},
    time::timeout,
};

const OPEN_GRANT: &str = "POST:/api/v1/remote/database-tabs";
const REMOTE_GRANT: &str = "POST:/api/v1/remote/sessions";
const IDLE_MS: i64 = 300_000;
const REPLY_LIMIT: usize = (4 << 20) + 128;
pub(crate) type Registry = Arc<Mutex<HashMap<String, Arc<Tab>>>>;
struct Pending {
    response: oneshot::Sender<Result<Value, AppError>>,
    _slot: OwnedSemaphorePermit,
}
pub(crate) struct Tab {
    owner: String,
    tenant: uuid::Uuid,
    login: String,
    device: String,
    protocol: String,
    writer: tokio::sync::Mutex<Option<OwnedWriteHalf>>,
    stop: watch::Sender<bool>,
    next_id: AtomicU64,
    active: AtomicI64,
    work: Arc<Semaphore>,
    control: Arc<Semaphore>,
    pending: Mutex<HashMap<u64, Pending>>,
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/database-availability", get(availability))
        .route("/database-tabs", post(open))
        .route(
            "/database-tabs/{tab}",
            get(status).post(operate).delete(close),
        )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Open {
    device_id: String,
    protocol: String,
    authorization_token: String,
}
#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Action {
    Grid,
    Update,
    Design,
    Apply,
    Keys,
    Value,
    Createkey,
    Keycommand,
    Couchdbs,
    Couchfind,
    Kvlist,
    Kvread,
    Kvcreate,
    Databases,
    Collections,
    Documents,
    Insert,
    Replace,
    Schemas,
    Tables,
    Columns,
    Query,
    Next,
    Release,
    Begin,
    Commit,
    Rollback,
    Cancel,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    action: Action,
    #[serde(default)]
    payload: String,
    #[serde(default)]
    sql: String,
    #[serde(default)]
    schema: String,
    #[serde(default)]
    table: String,
    #[serde(default)]
    cursor: String,
    #[serde(default)]
    offset: u32,
}
impl Operation {
    fn valid(&self) -> bool {
        self.payload.len() <= 48 * 1024
            && (!matches!(self.action, Action::Couchdbs | Action::Couchfind)
                || (self.table.is_empty() && self.offset == 0))
            && (if matches!(
                self.action,
                Action::Documents
                    | Action::Insert
                    | Action::Replace
                    | Action::Grid
                    | Action::Update
                    | Action::Design
                    | Action::Apply
            ) {
                !self.schema.is_empty()
                    && !self.table.is_empty()
                    && serde_json::from_str::<serde_json::Map<String, Value>>(&self.payload).is_ok()
            } else if matches!(self.action, Action::Couchfind) {
                !self.schema.is_empty()
                    && serde_json::from_str::<serde_json::Map<String, Value>>(&self.payload).is_ok()
            } else if matches!(self.action, Action::Couchdbs) {
                self.schema.is_empty() && self.cursor.is_empty() && self.payload.is_empty()
            } else {
                matches!(
                    self.action,
                    Action::Keys
                        | Action::Value
                        | Action::Createkey
                        | Action::Keycommand
                        | Action::Kvlist
                        | Action::Kvread
                        | Action::Kvcreate
                ) || self.payload.is_empty()
            })
            && self.sql.len() <= 48 * 1024
            && self.schema.len() <= 512
            && self.table.len() <= 512
            && self.cursor.len() <= 128
            && self.offset <= 100000
            && (!matches!(self.action, Action::Query) || !self.sql.trim().is_empty())
            && (matches!(self.action, Action::Query) || self.sql.is_empty())
            && (!matches!(self.action, Action::Next | Action::Release) || !self.cursor.is_empty())
            && (!matches!(self.action, Action::Columns) || !self.table.is_empty())
    }
}
async fn audit(
    state: &AppState,
    who: &AuthorizedPrincipal,
    tab: &Tab,
    action: Value,
    stage: &str,
) -> Result<(), AppError> {
    let mut tx = state.data_access.database().begin().await?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            who,
            "remote.database.operation",
            "数据库工作台操作",
            &tab.device,
            &json!({"protocol":tab.protocol,"action":action,"stage":stage}),
        )
        .await?;
    tx.commit().await?;
    Ok(())
}
async fn grants(state: &AppState, who: &AuthorizedPrincipal) -> Result<(), AppError> {
    let iam = IamService::new(state.clone());
    for grant in [REMOTE_GRANT, OPEN_GRANT] {
        if !who.bootstrap_admin && !iam.has_api_grant(who, grant).await? {
            return Err(AppError::Forbidden("缺少数据库工作台权限".into()));
        }
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AvailabilityQuery {
    protocol: String,
}

async fn availability(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(req): Query<AvailabilityQuery>,
) -> Result<Json<ApiResponse<Value>>, AppError> {
    let who = IamService::new(state.clone())
        .authenticate(&headers)
        .await?;
    grants(&state, &who).await?;
    if req.protocol.len() > 128 {
        return Err(AppError::BadRequest("驱动标识过长".into()));
    }
    let status = policy(&state).await?.availability(&req.protocol);
    Ok(Json(ApiResponse::ok(json!({"status":status}))))
}

async fn open(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<Open>,
) -> Result<Json<ApiResponse<Value>>, AppError> {
    let who = IamService::new(state.clone())
        .authenticate(&headers)
        .await?;
    grants(&state, &who).await?;
    let cfg = policy(&state).await?;
    if !cfg.allows(&req.protocol) {
        return Err(AppError::Forbidden("数据库连接未启用".into()));
    }
    if req.device_id.is_empty()
        || req.device_id.len() > 128
        || !crate::database_catalog::supports(&req.protocol, "test_connection")
        || req.authorization_token.len() > 512
    {
        return Err(AppError::BadRequest("设备或驱动无效".into()));
    }
    let auth = AuthService::new(state.clone());
    let tenant = who.tenant_id.ok_or(AppError::Unauthorized)?;
    let context = audit_context::current()
        .filter(|c| c.actor_id == who.user_id && c.tenant_id == Some(tenant))
        .ok_or(AppError::Unauthorized)?;
    auth.consume_op_token(
        &headers,
        &req.authorization_token,
        &format!("remote.session.open:{}", req.device_id),
    )
    .await?;
    let (stop, mut cancel) = watch::channel(false);
    let tab = Arc::new(Tab {
        owner: who.user_id.clone(),
        tenant,
        login: who.session_id.clone(),
        device: req.device_id,
        protocol: req.protocol,
        writer: Default::default(),
        stop,
        next_id: AtomicU64::new(2),
        active: AtomicI64::new(now_epoch_millis()),
        work: Arc::new(Semaphore::new(1)),
        control: Arc::new(Semaphore::new(1)),
        pending: Default::default(),
    });
    check_access(&state, &tab).await?;
    let id = uuid::Uuid::new_v4().to_string();
    {
        let mut registry = state
            .database_tabs
            .lock()
            .map_err(AppError::internal_from)?;
        if registry.len() >= usize::from(cfg.session_limit)
            || registry.values().filter(|t| t.owner == who.user_id).count() >= 4
        {
            return Err(AppError::TooManyRequests(5));
        }
        registry.insert(id.clone(), tab.clone());
    }
    let (ready, rx) = oneshot::channel::<Result<(), AppError>>();
    let task_id = id.clone();
    tokio::spawn(audit_context::scope(context, async move {
        let mut ready = Some(ready);
        let run = async {
            audit(&state, &who, &tab, json!("open"), "requested").await?;
            let (mut reader, writer) = timeout(
                Duration::from_secs(cfg.connect_timeout_seconds.into()),
                connect(&state, &tab),
            )
            .await
            .map_err(|_| AppError::ServiceUnavailable)??;
            check_access(&state, &tab).await?;
            *tab.writer.lock().await = Some(writer);
            audit(&state, &who, &tab, json!("open"), "connected").await?;
            if ready
                .take()
                .ok_or(AppError::Internal)?
                .send(Ok(()))
                .is_err()
            {
                return Err(AppError::ServiceUnavailable);
            }
            let watch_auth = async {
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if now_epoch_millis() - tab.active.load(Ordering::Relaxed) > IDLE_MS {
                        return Err(AppError::Unauthorized);
                    }
                    check_access(&state, &tab).await?;
                }
            };
            let read = async {
                loop {
                    let line = read_frame(&mut reader, REPLY_LIMIT).await?;
                    let id = line["id"].as_u64().ok_or(AppError::ServiceUnavailable)?;
                    let pending = tab
                        .pending
                        .lock()
                        .map_err(AppError::internal_from)?
                        .remove(&id)
                        .ok_or(AppError::ServiceUnavailable)?;
                    let result = if line["ok"] == true {
                        Ok(line.get("result").cloned().unwrap_or(Value::Null))
                    } else {
                        Err(AppError::BadRequest(
                            "驱动未完成操作，请检查对象、语句或数据库账号权限".into(),
                        ))
                    };
                    drop(pending._slot);
                    let _ = pending.response.send(result);
                }
            };
            tokio::select! { value=read=>value, value=watch_auth=>value, _=cancel.changed()=>Ok(()) }
        };
        let result: Result<(), AppError> = run.await;
        if let Some(sender) = ready {
            let _ = sender.send(result);
        }
        if let Ok(mut registry) = state.database_tabs.lock() {
            registry.remove(&task_id);
        }
        if let Ok(mut pending) = tab.pending.lock() {
            pending.clear();
        }
        tab.writer.lock().await.take();
        let _ = audit(&state, &who, &tab, json!("close"), "closed").await;
    }));
    rx.await.map_err(|_| AppError::ServiceUnavailable)??;
    Ok(Json(ApiResponse::ok(json!({"sessionId":id}))))
}
async fn read_frame<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Value, AppError> {
    let mut bytes = Vec::new();
    let n = reader
        .take(limit as u64 + 1)
        .read_until(b'\n', &mut bytes)
        .await
        .map_err(|_| AppError::ServiceUnavailable)?;
    if n > limit || bytes.last() != Some(&b'\n') {
        return Err(AppError::ServiceUnavailable);
    }
    serde_json::from_slice(&bytes).map_err(|_| AppError::ServiceUnavailable)
}
async fn connect(
    state: &AppState,
    tab: &Tab,
) -> Result<(BufReader<tokio::net::unix::OwnedReadHalf>, OwnedWriteHalf), AppError> {
    let plan = RemoteService::new(state.clone())
        .database_plan(&tab.device, &tab.protocol, "database_open")
        .await?;
    let mut socket = UnixStream::connect("/run/devicemanage/database-workspace.sock")
        .await
        .map_err(|_| AppError::ServiceUnavailable)?;
    let bytes = serde_json::to_vec(&plan).map_err(AppError::internal_from)?;
    socket
        .write_u32(bytes.len() as u32)
        .await
        .map_err(|_| AppError::ServiceUnavailable)?;
    socket
        .write_all(&bytes)
        .await
        .map_err(|_| AppError::ServiceUnavailable)?;
    let (reader, writer) = socket.into_split();
    let mut reader = BufReader::new(reader);
    if read_frame(&mut reader, 1024).await?["ok"] != true {
        return Err(AppError::ServiceUnavailable);
    }
    Ok((reader, writer))
}
// 登录撤销与资源撤权是两条独立路径，长查询返回结果前也要复核。
async fn check_access(state: &AppState, tab: &Tab) -> Result<(), AppError> {
    let result = async {
        let live = AuthService::new(state.clone())
            .current_session_by_hash(&tab.login)
            .await?;
        let stopped = *tab.stop.borrow();
        if stopped || live.user_id != tab.owner || live.tenant_id != Some(tab.tenant)
            || !policy(state).await?.allows(&tab.protocol)
        {
            return Err(tab_unavailable());
        }
        let allowed: bool = state.data_access.database().in_context(async |conn| {
            sqlx::query_scalar("SELECT EXISTS (SELECT FROM data.database_workspace_methods WHERE id=$1 AND protocol=$2)")
                .bind(&tab.device).bind(&tab.protocol).fetch_one(conn).await.map_err(AppError::from)
        }).await?;
        if !allowed {
            return Err(tab_unavailable());
        }
        Ok(())
    }.await;
    if result.is_err() {
        tab.stop.send_replace(true);
    }
    result
}
fn tab_unavailable() -> AppError {
    AppError::NotFound("工作台连接不可用".into())
}
async fn owned(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
) -> Result<(Arc<Tab>, AuthorizedPrincipal), AppError> {
    let who = IamService::new(state.clone()).authenticate(headers).await?;
    let tab = state
        .database_tabs
        .lock()
        .map_err(AppError::internal_from)?
        .get(id)
        .filter(|tab| {
            tab.owner == who.user_id
                && tab.login == who.session_id
                && Some(tab.tenant) == who.tenant_id
        })
        .cloned()
        .ok_or_else(tab_unavailable)?;
    Ok((tab, who))
}
// 查询授权状态不访问目标，也不延长工作台的闲置期限。
async fn status(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ApiResponse<()>>, AppError> {
    let (tab, _) = owned(&state, &headers, &id).await?;
    check_access(&state, &tab).await?;
    Ok(Json(ApiResponse::ok(())))
}
async fn close(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ApiResponse<()>>, AppError> {
    let (tab, _) = owned(&state, &headers, &id).await?;
    tab.stop.send_replace(true);
    Ok(Json(ApiResponse::ok(())))
}
async fn operate(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<Operation>,
) -> Result<Json<ApiResponse<Value>>, AppError> {
    if !req.valid() {
        return Err(AppError::BadRequest("工作台操作参数无效".into()));
    }
    let (tab, who) = owned(&state, &headers, &id).await?;
    check_access(&state, &tab).await?;
    let cfg = policy(&state).await?;
    if !cfg.allows(&tab.protocol) {
        tab.stop.send_replace(true);
        return Err(tab_unavailable());
    }
    if !crate::database_catalog::supports(&tab.protocol, json!(req.action).as_str().unwrap_or(""))
        || (matches!(req.action, Action::Documents | Action::Grid)
            && req.offset >= u32::from(cfg.max_rows))
    {
        return Err(AppError::BadRequest(
            "当前驱动不支持此操作或已达到结果上限".into(),
        ));
    }
    let slot = if matches!(req.action, Action::Cancel) {
        &tab.control
    } else {
        &tab.work
    };
    let permit = slot
        .clone()
        .try_acquire_owned()
        .map_err(|_| AppError::Conflict("已有操作正在执行".into()))?;
    audit(&state, &who, &tab, json!(req.action), "requested").await?;
    tab.active.store(now_epoch_millis(), Ordering::Relaxed);
    let result = exchange(tab.clone(), &req, &cfg, permit)
        .await
        .and_then(|mut value| {
            if matches!(req.action, Action::Documents) {
                let count = value["documents"]
                    .as_array()
                    .ok_or(AppError::ServiceUnavailable)?
                    .len() as u64;
                let end = u64::from(req.offset) + count;
                value["hasMore"] = json!(
                    count != 0
                        && end < u64::from(cfg.max_rows)
                        && value["hasMore"].as_bool().unwrap_or(false)
                );
            }
            Ok(value)
        });
    audit(
        &state,
        &who,
        &tab,
        json!(req.action),
        if result.is_ok() {
            "completed"
        } else {
            "failed"
        },
    )
    .await?;
    check_access(&state, &tab).await?;

    Ok(Json(ApiResponse::ok(result?)))
}
async fn exchange(
    tab: Arc<Tab>,
    req: &Operation,
    cfg: &DatabasePolicy,
    permit: OwnedSemaphorePermit,
) -> Result<Value, AppError> {
    let id = tab.next_id.fetch_add(1, Ordering::Relaxed);
    let mut msg = json!(req);
    msg["id"] = json!(id);
    msg["pageSize"] = json!(cfg.page_size);
    msg["timeout"] = json!(cfg.query_timeout_seconds);
    msg["maxRows"] = json!(cfg.max_rows);
    let mut bytes = serde_json::to_vec(&msg).map_err(AppError::internal_from)?;
    bytes.push(b'\n');
    let (tx, rx) = oneshot::channel();
    // 请求脱离 HTTP 处理协程后仍受期限约束，浏览器断开不会遗留半帧或永久占用执行槽。
    let t = tab.clone();
    let deadline = Duration::from_secs(u64::from(cfg.query_timeout_seconds) + 2);
    tokio::spawn(async move {
        let result = timeout(deadline, async {
            tab.pending.lock().map_err(AppError::internal_from)?.insert(
                id,
                Pending {
                    response: tx,
                    _slot: permit,
                },
            );
            {
                let mut guard = tab.writer.lock().await;
                guard
                    .as_mut()
                    .ok_or(AppError::ServiceUnavailable)?
                    .write_all(&bytes)
                    .await
                    .map_err(|_| AppError::ServiceUnavailable)?;
            }
            rx.await.map_err(|_| AppError::ServiceUnavailable)?
        })
        .await;
        match result {
            Ok(Err(AppError::ServiceUnavailable)) | Err(_) => {
                tab.stop.send_replace(true);
                Err(AppError::ServiceUnavailable)
            }
            Ok(r) => r,
        }
    })
    .await
    .map_err(|_| {
        t.stop.send_replace(true);
        AppError::Internal
    })?
}
