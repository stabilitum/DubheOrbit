use crate::{
    device_probe::ProbeConfig,
    domain::{assets::DeviceLayout, iam::AuthorizedPrincipal, snmp::SaveDeviceMonitoringRequest},
    error::AppError,
    response::ApiResponse,
    service::{audit::AuditService, auth::AuthService},
    state::AppState,
};
use axum::{
    Json,
    extract::{Extension, State},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Defaults {
    system_type: String,
    protocol: String,
    layout: DeviceLayout,
    #[serde(alias = "groupId")]
    group_name: String,
    node_id: Option<String>,
    owner_id: Option<String>,
    description: Option<String>,
    rdp_validate_certificate: bool,
    probe_config: Option<ProbeConfig>,
    monitoring: Option<SaveDeviceMonitoringRequest>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Change {
    name: String,
    action: String,
    defaults: Option<Defaults>,
    description: Option<String>,
    op_token: String,
}

pub async fn list(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<Value>>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let rows = sqlx::query_as::<_, (String, String, bool)>(
        "SELECT p.name,(p.defaults::jsonb || jsonb_build_object('groupId',coalesce(g.group_id,'DEFAULT'),
             'groupName',coalesce(g.name,'默认分组')))::text,p.preferred FROM data.device_platforms p
         LEFT JOIN data.device_groups g ON g.tenant_id=p.tenant_id AND g.group_id=p.defaults::jsonb->>'groupName'
         WHERE p.tenant_id=data.session_tenant() ORDER BY p.name",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut result = Vec::with_capacity(rows.len());
    for (name, data, preferred) in rows {
        result.push(json!({"name":name,"preferred":preferred,"defaults":serde_json::from_str::<Value>(&data).map_err(AppError::internal_from)?}));
    }
    Ok(Json(ApiResponse::ok(result)))
}

fn valid_description(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 4000 && value.chars().count() <= 1000
}

pub async fn change(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(req): Json<Change>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    if principal.tenant_id.is_none() || principal.bootstrap_admin {
        return Err(AppError::Forbidden("需要租户身份".into()));
    }
    let name = crate::security::input::normalize_required_single_line(&req.name, "平台名称", 64)?;
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &req.op_token,
            crate::security::op_token_scope::ASSETS_PLATFORM_WRITE,
        )
        .await?;
    let mut defaults = req.defaults;
    if let Some(probes) = defaults.as_mut().and_then(|d| d.probe_config.as_mut()) {
        let policy = crate::service::device_probe::load_policy(&state).await?;
        *probes = probes.restricted(&policy);
    }
    let mut tx = state.data_access.database().begin().await?;
    let mut secrets = json!({});
    match (req.action.as_str(), &mut defaults) {
        ("create" | "update", Some(d)) => {
            if !matches!(
                d.system_type.as_str(),
                "windows"
                    | "linux"
                    | "unix"
                    | "other"
                    | "cisco"
                    | "h3c"
                    | "huawei"
                    | "directory"
                    | "cloud"
                    | "web"
            ) && crate::database_catalog::network_profile(&d.system_type).is_none()
            {
                return Err(AppError::BadRequest("请选择有效的系统类型".into()));
            }
            d.layout.validate(&d.protocol)?;
            if d.description.as_ref().is_some_and(|s| s.len() > 1000)
                || d.probe_config.as_ref().is_some_and(|p| !p.valid())
            {
                return Err(AppError::BadRequest("平台说明或探测设置无效".into()));
            }
            let methods = &d.layout.methods;
            let protocols: Vec<_> = methods.iter().map(|m| m.protocol.as_str()).collect();
            if let Some(node) = d.node_id.as_deref().filter(|id| !id.is_empty()) {
                let assigned: bool = sqlx::query_scalar("SELECT api.lock_assigned_device_node($1)")
                    .bind(node)
                    .fetch_one(&mut *tx)
                    .await?;
                if !assigned {
                    return Err(AppError::Forbidden("该节点不在当前分配范围内".into()));
                }
            }
            if d.group_name != "DEFAULT" {
                d.group_name = sqlx::query_scalar::<_, String>(
                    "SELECT g.group_id FROM data.device_groups g JOIN data.asset_creation_departments a
                     ON (a.tenant_id,a.id)=(g.tenant_id,g.department_id)
                     WHERE g.group_id=$1 OR (a.home AND g.name=$1)",
                )
                .bind(&d.group_name)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| AppError::BadRequest("请选择有效的设备分组".into()))?;
            }
            let valid: bool = sqlx::query_scalar(
                "SELECT ($1='DEFAULT' OR EXISTS(SELECT FROM data.device_groups WHERE tenant_id=data.session_tenant() AND group_id=$1))
                 AND ($2='' OR EXISTS(SELECT FROM data.nodes WHERE id=$2 AND type<>'backup'))
                 AND ($3='' OR EXISTS(SELECT FROM data.iam_users WHERE tenant_id=data.session_tenant() AND id=$3))
                 AND (SELECT count(*) FROM data.credential_metadata WHERE can_bind
                      AND id=ANY($4) AND category='account-template' AND protocol=ANY($5::text[]))=cardinality($4::text[])",
            )
            .bind(&d.group_name)
            .bind(d.node_id.as_deref().unwrap_or(""))
            .bind(d.owner_id.as_deref().unwrap_or(""))
            .bind(&d.layout.accounts)
            .bind(protocols)
            .fetch_one(&mut *tx)
            .await?;
            if !valid {
                return Err(AppError::BadRequest(
                    "平台引用无效，或账户模板与连接协议不匹配".into(),
                ));
            }
            if let Some(m) = &mut d.monitoring {
                // OID 库仍由独立执行器托管，尚不能从该边界确认其租户归属。
                if m.oid_library_id.as_deref().is_some_and(|id| !id.is_empty()) {
                    return Err(AppError::BadRequest("当前不能绑定未分配的 OID 库".into()));
                }
                crate::service::snmp::check_preset(m.clone())?;
                for item in m.items.iter_mut().flatten() {
                    item.id = None;
                }
                m.expected_revision = None;
                m.inherit_platform = None;
                m.op_token = None;
                for (key, field) in [
                    ("community", &mut m.community),
                    ("authPassphrase", &mut m.auth_passphrase),
                    ("privPassphrase", &mut m.priv_passphrase),
                ] {
                    if let Some(s) = field.take().filter(|s| !s.is_empty()) {
                        secrets[key] = Value::String(state.credential_cipher.encrypt(&s)?);
                    }
                }
            }
        }
        ("describe", None) if req.description.as_deref().is_some_and(valid_description) => (),
        ("delete", None) => (),
        _ => return Err(AppError::BadRequest("平台操作无效".into())),
    }
    let changed: bool =
        sqlx::query_scalar("SELECT api.write_device_platform($1,$2::jsonb,$3::jsonb,$4)")
            .bind(&name)
            .bind(if req.action == "describe" {
                json!({"description":req.description}).to_string()
            } else {
                serde_json::to_string(&defaults).map_err(AppError::internal_from)?
            })
            .bind(secrets.to_string())
            .bind(&req.action)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| match &e {
                sqlx::Error::Database(d) if d.is_foreign_key_violation() => {
                    AppError::Conflict("平台正在被设备使用".into())
                }
                _ => e.into(),
            })?;
    if !changed {
        return Err(AppError::Conflict("平台重名、不存在或为内置平台".into()));
    }
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            &principal,
            "assets.platform.changed",
            "设备平台变更",
            &name,
            &json!({"action":req.action}),
        )
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(true)))
}

/// 初始化从同一条查询读取设备当前选型的预设和密钥，不采信客户端送来的预设值。
pub async fn inherit_monitoring(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
    request: &mut SaveDeviceMonitoringRequest,
) -> Result<(), AppError> {
    let Some(name) = request.inherit_platform.take() else {
        return Ok(());
    };
    let (preset, raw): (Option<String>, String) = sqlx::query_as(
        "SELECT (p.defaults->'monitoring')::text, p.secrets::text FROM data.devices d
         JOIN data.device_platforms p ON (p.tenant_id,p.name)=(d.tenant_id,d.platform_name)
         WHERE d.id=$1 AND p.name=$2",
    )
    .bind(id)
    .bind(name)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| AppError::BadRequest("设备平台已变更".into()))?;
    *request = preset
        .as_deref()
        .map(serde_json::from_str::<Option<SaveDeviceMonitoringRequest>>)
        .transpose()
        .map_err(AppError::internal_from)?
        .flatten()
        .filter(|p| p.enabled)
        .ok_or_else(|| AppError::BadRequest("当前选型没有启用监控预设".into()))?;
    for item in request.items.iter_mut().flatten() {
        item.id = None;
    }
    let secrets: Value = serde_json::from_str(&raw).map_err(AppError::internal_from)?;
    for (key, field) in [
        ("community", &mut request.community),
        ("authPassphrase", &mut request.auth_passphrase),
        ("privPassphrase", &mut request.priv_passphrase),
    ] {
        if field.as_deref().unwrap_or("").is_empty()
            && let Some(cipher) = secrets[key].as_str()
        {
            *field = Some(state.credential_cipher.decrypt(cipher)?);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BatchChange {
    names: Vec<String>,
    action: String,
    description: Option<String>,
    op_token: String,
}

/// 在当前租户内原子修改选型备注或删除选型；审计失败同样回滚。
pub async fn batch(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(req): Json<BatchChange>,
) -> Result<Json<ApiResponse<i32>>, AppError> {
    if principal.tenant_id.is_none() || principal.bootstrap_admin {
        return Err(AppError::Forbidden("需要租户身份".into()));
    }
    if !(1..=100).contains(&req.names.len()) {
        return Err(AppError::BadRequest("一次请选择 1 至 100 个选型".into()));
    }
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &req.op_token,
            crate::security::op_token_scope::ASSETS_PLATFORM_WRITE,
        )
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let count: i32 = sqlx::query_scalar("SELECT api.batch_device_platforms($1,$2,$3)")
        .bind(&req.names)
        .bind(&req.action)
        .bind(&req.description)
        .fetch_one(&mut *tx)
        .await
        .map_err(
            |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                Some("22023") => AppError::BadRequest("批量操作参数无效".into()),
                Some("P0002") => AppError::NotFound("选型不存在或不可见".into()),
                Some("23503" | "23514") => AppError::Conflict("内置或使用中的选型不能删除".into()),
                _ => error.into(),
            },
        )?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            &principal,
            "assets.platform.batch",
            "批量变更设备选型",
            &req.names[0],
            &json!({"action":req.action,"names":req.names}),
        )
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(count)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreferredPlatform {
    system_type: String,
    #[serde(deserialize_with = "Option::deserialize")]
    previous: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    next: Option<String>,
    op_token: String,
}

pub async fn set_preferred(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(req): Json<PreferredPlatform>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    if principal.tenant_id.is_none() || principal.bootstrap_admin {
        return Err(AppError::Forbidden("需要租户身份".into()));
    }
    let system =
        crate::security::input::normalize_required_single_line(&req.system_type, "系统类型", 128)?;
    for name in [&req.previous, &req.next].into_iter().flatten() {
        crate::security::input::normalize_required_single_line(name, "选型名称", 64)?;
    }
    AuthService::new(state.clone())
        .consume_op_token(
            &headers,
            &req.op_token,
            crate::security::op_token_scope::ASSETS_PLATFORM_WRITE,
        )
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    sqlx::query("SELECT api.set_preferred_device_platform($1,$2,$3)")
        .bind(&system)
        .bind(&req.previous)
        .bind(&req.next)
        .execute(&mut *tx)
        .await
        .map_err(
            |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                Some("42501") => AppError::Forbidden("缺少租户设备管理权限".into()),
                Some("P0001") => AppError::Conflict("默认选型已被更改，请重新打开编辑".into()),
                Some("22023") => AppError::BadRequest("选型不在当前系统或租户内".into()),
                _ => error.into(),
            },
        )?;
    AuditService::new(state.clone())
        .record_iam_mutation_in_transaction(
            &mut tx,
            &principal,
            "assets.platform.default.changed",
            "租户默认设备选型已更新",
            &system,
            &json!({"previous":req.previous,"next":req.next}),
        )
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(true)))
}
