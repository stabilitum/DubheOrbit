use crate::{
    error::AppError,
    response::ApiResponse,
    security::{
        input::{normalize_required_single_line, normalize_ssh_host_key_line},
        op_token_scope::ASSETS_DEVICE_CREATE,
    },
    service::{
        assets::resolve_ssh_host_key,
        auth::{AuthService, valid_tenant_code},
    },
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Row {
    name: String,
    address: String,
    platform: String,
    protocol: Option<String>,
    port: Option<u16>,
    department_id: Option<String>,
    owner_id: Option<String>,
    #[serde(default)]
    co_owner_ids: Vec<String>,
    #[serde(alias = "groupId")]
    group_name: Option<String>,
    credential_id: Option<String>,
    description: Option<String>,
    ssh_host_key_line: Option<String>,
    #[serde(skip_deserializing)]
    ssh_host_key_fingerprint: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Import {
    rows: Vec<Row>,
    op_token: String,
}

type Reply = Result<Json<ApiResponse<i32>>, AppError>;

pub(super) async fn tenant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<Import>,
) -> Reply {
    submit(state, headers, None, input).await
}

pub(crate) async fn customer(
    State(state): State<AppState>,
    Path(code): Path<String>,
    headers: HeaderMap,
    Json(input): Json<Import>,
) -> Reply {
    if !valid_tenant_code(&code) {
        return Err(AppError::BadRequest("客户代码无效".into()));
    }
    submit(state, headers, Some(code), input).await
}

async fn submit(
    state: AppState,
    headers: HeaderMap,
    code: Option<String>,
    mut input: Import,
) -> Reply {
    if !(1..=100).contains(&input.rows.len()) {
        return Err(AppError::BadRequest("每批可登记 1 至 100 台设备".into()));
    }
    for row in &mut input.rows {
        row.name = normalize_required_single_line(&row.name, "设备名称", 255)?;
        row.address = normalize_required_single_line(&row.address, "设备地址", 255)?;
        row.platform = normalize_required_single_line(&row.platform, "设备平台", 64)?;
        if let Some(line) = row.ssh_host_key_line.as_deref() {
            let (fingerprint, key) =
                resolve_ssh_host_key(true, None, normalize_ssh_host_key_line(line)?)?;
            row.ssh_host_key_line = key;
            row.ssh_host_key_fingerprint = fingerprint;
        }
    }
    AuthService::new(state.clone())
        .consume_op_token(&headers, &input.op_token, ASSETS_DEVICE_CREATE)
        .await?;
    let mut tx = state.data_access.database().begin().await?;
    let count = sqlx::query_scalar("SELECT api.import_devices($1,$2::text::jsonb)")
        .bind(code)
        .bind(serde_json::to_string(&input.rows).map_err(AppError::internal_from)?)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| {
            match error
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref()
            {
                Some("42501") => AppError::Forbidden("无权在所选客户或部门登记设备".into()),
                Some("23505") => AppError::Conflict("设备名称已存在，整批已撤销".into()),
                Some("23514" | "23503" | "22023" | "P0002" | "22001") => {
                    AppError::BadRequest("设备选型、连接参数或归属成员无效，整批已撤销".into())
                }
                _ => error.into(),
            }
        })?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(count)))
}
