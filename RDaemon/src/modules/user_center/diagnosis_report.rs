use super::device_diagnosis::diagnosis_error;
use crate::{
    domain::snmp_trigger::DiagnosisNodataChange,
    error::AppError,
    plugin::snmp_executor::SnmpExecutorClient,
    response::ApiResponse,
    security::{input::normalize_identifier, op_token_scope::DIAGNOSIS_REPORT_PREFIX},
    service::auth::AuthService,
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

type Reply = Result<Json<ApiResponse<Value>>, AppError>;
fn executor(state: &AppState) -> SnmpExecutorClient {
    SnmpExecutorClient::new(
        state
            .config
            .plugins
            .snmp_watcher
            .api
            .executor_socket_path
            .clone(),
    )
}
fn conflict() -> AppError {
    AppError::Conflict("报告或规则已变更，请重新打开并核对".into())
}
async fn verify(
    state: &AppState,
    headers: &HeaderMap,
    token: &str,
    fields: String,
) -> Result<(), AppError> {
    let digest = Sha256::digest(fields.as_bytes());
    AuthService::new(state.clone())
        .consume_op_token(
            headers,
            token,
            &format!("{DIAGNOSIS_REPORT_PREFIX}{digest:x}"),
        )
        .await?;
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Side {
    customer: bool,
}
pub(super) async fn read(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<Side>,
) -> Reply {
    let mut tx = state.data_access.database().begin().await?;
    let report: Value = sqlx::query_scalar("SELECT api.nodata_report($1,$2)")
        .bind(id)
        .bind(q.customer)
        .fetch_one(&mut *tx)
        .await
        .map_err(diagnosis_error)?;
    let mut rules = Vec::new();
    if !q.customer {
        let (realm, device): (Uuid, String) =
            sqlx::query_as("SELECT realm,device FROM api.nodata_diagnosis_target($1)")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(diagnosis_error)?;
        rules = executor(&state)
            .diagnosis_nodata_rules(realm, &device, None)
            .await?;
    }
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(
        json!({"report":report,"rules":rules}),
    )))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Proposal {
    previous: Option<Uuid>,
    rule_id: String,
    revision: i64,
    new_seconds: i32,
    op_token: String,
}
pub(super) async fn propose(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(q): Json<Proposal>,
) -> Reply {
    let rule = normalize_identifier(&q.rule_id, "规则编号", 64)?;
    if !(60..=7200).contains(&q.new_seconds) || q.revision < 0 {
        return Err(AppError::BadRequest(
            "等待时间须为 60 至 7200 秒，规则版本须有效".into(),
        ));
    }
    verify(
        &state,
        &headers,
        &q.op_token,
        format!(
            "propose\0{id}\0{}\0{rule}\0{}\0{}",
            q.previous.map(|v| v.to_string()).unwrap_or_default(),
            q.revision,
            q.new_seconds
        ),
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    let (realm, device): (Uuid, String) =
        sqlx::query_as("SELECT realm,device FROM api.nodata_diagnosis_target($1)")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(diagnosis_error)?;
    let r = executor(&state)
        .diagnosis_nodata_rules(realm, &device, Some(&rule))
        .await?
        .into_iter()
        .find(|r| r.revision == q.revision)
        .ok_or_else(conflict)?;
    let version: Uuid =
        sqlx::query_scalar("SELECT api.propose_nodata_report($1,$2,$3,$4,$5,$6,$7)")
            .bind(id)
            .bind(q.previous)
            .bind(rule)
            .bind(r.name)
            .bind(r.revision)
            .bind(r.seconds)
            .bind(q.new_seconds)
            .fetch_one(&mut *tx)
            .await
            .map_err(diagnosis_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"version":version}))))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Decision {
    version: Uuid,
    op_token: String,
}
pub(super) async fn approve(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(q): Json<Decision>,
) -> Reply {
    verify(
        &state,
        &headers,
        &q.op_token,
        format!("approve\0{id}\0{}", q.version),
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.approve_nodata_report($1,$2)")
        .bind(id)
        .bind(q.version)
        .execute(&mut *tx)
        .await
        .map_err(diagnosis_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(Value::Null)))
}
pub(super) async fn execute(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(q): Json<Decision>,
) -> Reply {
    verify(
        &state,
        &headers,
        &q.op_token,
        format!("execute\0{id}\0{}", q.version),
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.reserve_nodata_execution($1,$2)")
        .bind(id)
        .bind(q.version)
        .execute(&mut *tx)
        .await
        .map_err(diagnosis_error)?;
    tx.commit().await?;
    let mut tx = state.data_access.database().begin().await?;
    let sqlx::types::Json(change): sqlx::types::Json<DiagnosisNodataChange> =
        sqlx::query_scalar("SELECT api.authorize_nodata_execution($1,$2)")
            .bind(id)
            .bind(q.version)
            .fetch_one(&mut *tx)
            .await
            .map_err(diagnosis_error)?;
    let revision = executor(&state)
        .apply_diagnosis_nodata(&change)
        .await?
        .ok_or_else(conflict)?;
    sqlx::query("SELECT api.record_nodata_execution($1,$2,$3)")
        .bind(id)
        .bind(q.version)
        .bind(revision)
        .execute(&mut *tx)
        .await
        .map_err(diagnosis_error)?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(json!({"applied":true}))))
}

/// 对账只封存已分发的版本并读取执行库回执；不能代替失权的操作者重试写规则。
pub(crate) fn spawn_nodata_reconciliation(state: &AppState) {
    let state = state.clone();
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(std::time::Duration::from_secs(5));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut cursor = None;
        loop {
            ticks.tick().await;
            if let Err(err) = recover_page(&state, &mut cursor).await {
                tracing::warn!(%err,"无数据规则回执扫描失败");
            }
        }
    });
}
async fn recover_page(state: &AppState, cursor: &mut Option<Uuid>) -> Result<(), AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let page = sqlx::query_scalar::<_, Uuid>("SELECT * FROM api.pending_nodata_recovery($1)")
        .bind(*cursor)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    *cursor = if page.len() == 32 {
        page.last().copied()
    } else {
        None
    };
    for version in page {
        if let Err(err) = recover_one(state, version).await {
            tracing::warn!(%version,%err,"无数据规则回执尚未确认");
        }
    }
    Ok(())
}
async fn recover_one(state: &AppState, version: Uuid) -> Result<(), AppError> {
    use crate::domain::snmp_trigger::NodataSettlement;
    let mut tx = state.data_access.database().begin().await?;
    if let Some((realm, ticket)) =
        sqlx::query_as::<_, (Uuid, Uuid)>("SELECT realm,ticket FROM api.lock_nodata_recovery($1)")
            .bind(version)
            .fetch_optional(&mut *tx)
            .await?
    {
        let revision = match executor(state)
            .seal_nodata_result(realm, version, ticket)
            .await?
        {
            NodataSettlement::Applied(v) => Some(v),
            NodataSettlement::Sealed => None,
        };
        sqlx::query("SELECT api.settle_recovered_nodata($1,$2)")
            .bind(version)
            .bind(revision)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}
