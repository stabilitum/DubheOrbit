use axum::extract::{DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;

use crate::domain::assets::{
    CredentialCreateRequest, CredentialList, CredentialListQuery, CredentialOptionView,
    CredentialUpdateRequest, DeviceBatchRequest, DeviceBatchResultView, DeviceListQuery,
    DevicePage, DeviceSaveRequest, DeviceView, NodeSaveRequest, NodeUpdateRequest, NodeView,
};
use crate::domain::iam::{AuthorizedPrincipal, IamMutationResultView, RoleDeleteRequest};
use crate::domain::snmp::{DeviceMonitoringConfigView, SaveDeviceMonitoringRequest};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::assets::AssetsService;
use crate::service::snmp::SnmpService;
use crate::state::AppState;

mod access_rules;
mod capabilities;
mod department_transfers;
pub(super) mod import;
mod ownership;

const ASSETS_JSON_BODY_LIMIT_BYTES: usize = 512 * 1024;

/// 设备连通性试连请求（`POST /api/v1/my-assets/devices/test-connection`，A3）。
///
/// 与前端 `testDeviceConnectionApi` 的载荷对齐：设备**尚未创建**，故没有 `deviceId`。
/// `deny_unknown_fields` 保证字段名写错即 400，而不是被静默忽略后当成默认值去连。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceTestConnectionRequest {
    address: String,
    protocol: String,
    #[serde(default)]
    ssh_port: Option<i32>,
    #[serde(default)]
    ssh_username: Option<String>,
    #[serde(default)]
    ssh_password: Option<String>,
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    ssh_host_key_line: Option<String>,
    #[serde(default)]
    rdp_validate_certificate: Option<bool>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceTestConnectionView {
    success: bool,
    level: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DiscoverSshHostKeyRequest {
    address: String,
    ssh_port: Option<i32>,
}

async fn discover_ssh_host_key(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Json(payload): Json<DiscoverSshHostKeyRequest>,
) -> Result<Json<ApiResponse<crate::service::remote::DiscoveredSshHostKey>>, AppError> {
    Ok(Json(ApiResponse::ok(
        crate::service::remote::RemoteService::new(state)
            .discover_ssh_host_key(&principal, payload.address, payload.ssh_port)
            .await?,
    )))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(super::cross_transfers::tenant_routes())
        .route(
            "/platforms",
            get(super::platforms::list).post(super::platforms::change),
        )
        .route("/platforms/batch", post(super::platforms::batch))
        .route("/platforms/default", post(super::platforms::set_preferred))
        .route("/device-credential-options", get(device_credential_options))
        .route(
            "/device-probe-options",
            get(super::system::get_device_probe_policy),
        )
        .route("/device-nodes", get(device_nodes))
        .route("/device-owners", get(device_owners))
        .route("/device-departments", get(device_departments))
        .route("/groups", get(groups).post(manage_group))
        .route(
            "/capabilities",
            get(capabilities::list).post(capabilities::create),
        )
        .route("/capabilities/{id}/approve", post(capabilities::approve))
        .route("/capabilities/{id}/close", post(capabilities::close))
        .route("/grants", axum::routing::put(access_rules::grant))
        .route(
            "/self-grant-policy",
            get(access_rules::read_policy).put(access_rules::set_policy),
        )
        .route("/denials", axum::routing::put(access_rules::deny))
        .route("/devices", get(device_list).post(create_device))
        .route("/devices/import", post(import::tenant))
        .route("/devices/batch", post(device_batch))
        .route("/devices/claimable", get(ownership::claimable))
        .route("/devices/{id}/claim", post(ownership::claim))
        .route("/devices/{id}/transfer", post(ownership::transfer))
        .route(
            "/department-transfers",
            get(department_transfers::list).post(department_transfers::create),
        )
        .route(
            "/department-transfers/{id}/review",
            post(department_transfers::review),
        )
        .route(
            "/department-transfers/{id}/execute",
            post(department_transfers::execute),
        )
        .route("/devices/test-database", post(device_test_database))
        .route("/devices/test-connection", post(device_test_connection))
        .route("/devices/ssh-host-key", post(discover_ssh_host_key))
        .route("/devices/{id}", axum::routing::put(update_device))
        .route(
            "/devices/{id}/creator-grant/revoke",
            post(access_rules::revoke_creator),
        )
        .route(
            "/devices/{id}/monitoring",
            get(device_monitoring).put(save_device_monitoring),
        )
        .route("/credentials", get(credential_list).post(create_credential))
        .route(
            "/credentials/{id}",
            axum::routing::put(update_credential).delete(delete_credential),
        )
        .route("/nodes", get(node_list).post(create_node))
        .route(
            "/nodes/{id}",
            get(node_detail).put(update_node).delete(delete_node),
        )
        .layer(DefaultBodyLimit::max(ASSETS_JSON_BODY_LIMIT_BYTES))
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct GroupDetail {
    group_id: String,
    group_name: String,
    parent_group_id: Option<String>,
    department_path: String,
    is_default: bool,
    name: String,
    department_id: String,
    cidrs: Vec<String>,
    auto_assign: bool,
    description: String,
}

#[derive(serde::Serialize, sqlx::FromRow)]
struct DeviceOwnerOption {
    id: String,
    username: String,
    departments: Vec<String>,
}

#[derive(serde::Serialize, sqlx::FromRow)]
struct DeviceDepartmentOption {
    id: String,
    name: String,
    home: bool,
}

#[derive(serde::Serialize, sqlx::FromRow)]
struct DeviceNodeOption {
    id: String,
    name: String,
}

#[derive(serde::Serialize, sqlx::FromRow)]
struct DeviceCredentialOption {
    id: String,
    name: String,
    category: String,
    protocol: String,
}

async fn device_credential_options(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<DeviceCredentialOption>>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let options = sqlx::query_as::<_, DeviceCredentialOption>(
        "SELECT id, name, category, protocol FROM data.credential_metadata WHERE can_bind ORDER BY name, id",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(options)))
}

async fn device_nodes(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<DeviceNodeOption>>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let nodes = sqlx::query_as::<_, DeviceNodeOption>(
        "SELECT n.id, n.name FROM data.nodes n JOIN data.user_resources r ON r.node_id=n.id WHERE r.tenant_id=data.session_tenant() AND r.user_id=current_setting('adms.actor_id',true) ORDER BY n.name,n.id",
    ).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(nodes)))
}

async fn device_owners(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<DeviceOwnerOption>>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let users = sqlx::query_as::<_, DeviceOwnerOption>(
        "SELECT id, username, departments FROM data.asset_owner_options ORDER BY username,id",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(users)))
}

async fn device_departments(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<DeviceDepartmentOption>>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let options = sqlx::query_as::<_, DeviceDepartmentOption>(
        "SELECT id,name,home FROM data.asset_creation_departments ORDER BY path",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(options)))
}

async fn groups(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<GroupDetail>>>, AppError> {
    let mut tx = state.data_access.database().begin().await?;
    let groups = sqlx::query_as::<_, GroupDetail>(
        "SELECT g.group_id,g.name AS group_name,g.parent_group_id,g.is_default,
             (SELECT string_agg(a.name,' / ' ORDER BY p.pos) FROM unnest(d.path) WITH ORDINALITY p(id,pos)
               JOIN data.iam_user_groups a ON (a.tenant_id,a.id)=(d.tenant_id,p.id)) AS department_path,
             g.name,g.department_id,g.cidrs,g.auto_assign,g.description FROM data.device_groups g
         JOIN data.asset_creation_departments d ON (d.tenant_id,d.id)=(g.tenant_id,g.department_id)
         ORDER BY d.path,g.name",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(groups)))
}

async fn manage_group(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<crate::domain::assets::GroupChange>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state)
            .manage_group(&headers, &principal, payload)
            .await?,
    )))
}

// ---- Credentials -----------------------------------------------------------------------------

async fn credential_list(
    State(state): State<AppState>,
    Query(query): Query<CredentialListQuery>,
) -> Result<Json<ApiResponse<CredentialList>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state).credential_list(query).await?,
    )))
}

async fn create_credential(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<CredentialCreateRequest>,
) -> Result<Json<ApiResponse<CredentialOptionView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state)
            .create_credential(&headers, &principal, payload)
            .await?,
    )))
}

async fn update_credential(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<CredentialUpdateRequest>,
) -> Result<Json<ApiResponse<CredentialOptionView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state)
            .update_credential(&headers, &principal, &id, payload)
            .await?,
    )))
}

async fn delete_credential(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<crate::domain::assets::CredentialDeleteRequest>,
) -> Result<Json<ApiResponse<IamMutationResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state)
            .delete_credential(
                &headers,
                &principal,
                &id,
                &payload.op_token,
                &payload.additional_ids,
            )
            .await?,
    )))
}

// ---- Nodes -----------------------------------------------------------------------------------

async fn node_list(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<NodeView>>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state).node_list().await?,
    )))
}

async fn node_detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<NodeView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state).node_detail(&id).await?,
    )))
}

async fn create_node(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<NodeSaveRequest>,
) -> Result<Json<ApiResponse<NodeView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state)
            .create_node(&headers, &principal, payload)
            .await?,
    )))
}

async fn update_node(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<NodeUpdateRequest>,
) -> Result<Json<ApiResponse<NodeView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state)
            .update_node(&headers, &principal, &id, payload)
            .await?,
    )))
}

async fn delete_node(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<RoleDeleteRequest>,
) -> Result<Json<ApiResponse<IamMutationResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state)
            .delete_node(&headers, &principal, &id, &payload.op_token)
            .await?,
    )))
}

// ---- Devices ---------------------------------------------------------------------------------

async fn device_list(
    State(state): State<AppState>,
    Query(query): Query<DeviceListQuery>,
) -> Result<Json<ApiResponse<DevicePage>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state).device_list(query).await?,
    )))
}

async fn create_device(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<DeviceSaveRequest>,
) -> Result<Json<ApiResponse<DeviceView>>, AppError> {
    if payload.id.is_some()
        || payload.expected_revision.is_some()
        || payload.system_type.as_deref().is_none_or(str::is_empty)
        || payload.layout.is_none()
    {
        return Err(AppError::BadRequest(
            "新增设备必须选择系统和连接选型，且不能指定已有设备".into(),
        ));
    }
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state)
            .save_device(&headers, &principal, payload)
            .await?,
    )))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceGroupPatch {
    #[serde(alias = "groupId")]
    group_name: String,
    op_token: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DeviceUpdate {
    Group(DeviceGroupPatch),
    Full(Box<DeviceSaveRequest>),
}

async fn update_device(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DeviceUpdate>,
) -> Result<Json<ApiResponse<DeviceView>>, AppError> {
    let service = AssetsService::new(state);
    let device = match payload {
        DeviceUpdate::Group(patch) => {
            service
                .update_device_group(
                    &headers,
                    &principal,
                    &id,
                    &patch.group_name,
                    &patch.op_token,
                )
                .await?
        }
        DeviceUpdate::Full(mut request) => {
            if request.system_type.as_deref().is_none_or(str::is_empty)
                || request.layout.is_none()
                || !request
                    .expected_revision
                    .as_deref()
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(AppError::BadRequest(
                    "编辑设备必须提交系统、完整配置和版本".into(),
                ));
            }
            request.id = Some(id);
            service.save_device(&headers, &principal, *request).await?
        }
    };
    Ok(Json(ApiResponse::ok(device)))
}

async fn device_batch(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<DeviceBatchRequest>,
) -> Result<Json<ApiResponse<DeviceBatchResultView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        AssetsService::new(state)
            .device_batch(&headers, &principal, payload)
            .await?,
    )))
}

// ---- Device monitoring (SNMP) — delegated to SnmpService -------------------------------------

async fn device_monitoring(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<DeviceMonitoringConfigView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SnmpService::new(state)
            .device_monitoring(&principal, &id)
            .await?,
    )))
}

async fn save_device_monitoring(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<SaveDeviceMonitoringRequest>,
) -> Result<Json<ApiResponse<DeviceMonitoringConfigView>>, AppError> {
    Ok(Json(ApiResponse::ok(
        SnmpService::new(state)
            .save_device_monitoring(&headers, &principal, &id, payload)
            .await?,
    )))
}

/// 设备连通性试连（`POST /api/v1/my-assets/devices/test-connection`，A3）。
///
/// 语义：用**表单里的连接参数**、由 Gateway 经 guacd 发起一次**真实协议握手**，随后立即断开。
/// 注意它会真实尝试一次登录（RDP/VNC 亦然），这是 A3 定案接受的语义。
async fn device_test_connection(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    _headers: HeaderMap,
    Json(payload): Json<DeviceTestConnectionRequest>,
) -> Result<Json<ApiResponse<DeviceTestConnectionView>>, AppError> {
    let protocol = payload.protocol.trim().to_ascii_lowercase();
    let terminal = matches!(protocol.as_str(), "ssh" | "rdp" | "vnc" | "telnet");
    if !terminal
        && !matches!(protocol.as_str(), "ftp" | "sftp" | "smb" | "nfs" | "winrm")
        && crate::database_catalog::network_profile(&protocol).is_none()
    {
        return Err(AppError::BadRequest(
            "unsupported device protocol".to_string(),
        ));
    }
    let target = crate::service::remote::GuacdTarget {
        ip: None,
        address: Some(payload.address.trim().to_string()),
        ssh_port: payload.ssh_port,
        ssh_username: payload.ssh_username,
        credential_id: payload.credential_id,
        ssh_host_key_line: payload.ssh_host_key_line,
        rdp_validate_certificate: payload.rdp_validate_certificate,
        ssh_password: payload.ssh_password,
    };
    let service = crate::service::remote::RemoteService::new(state);
    let success = if terminal {
        service
            .test_connection(&principal, &target, &protocol)
            .await?
    } else {
        service.test_port(&principal, &target, &protocol).await?
    };
    let device_id = if success && protocol == "ssh" {
        crate::security::input::normalize_ssh_host_key_line(
            target.ssh_host_key_line.as_deref().unwrap_or_default(),
        )?
        .map(|line| crate::service::remote::ssh_key_fingerprint(&line))
        .transpose()?
    } else {
        None
    };
    Ok(Json(ApiResponse::ok(DeviceTestConnectionView {
        success,
        level: if terminal { "protocol" } else { "tcp" },
        device_id,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DatabaseTestRequest {
    device_id: String,
    protocol: String,
}

async fn device_test_database(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthorizedPrincipal>,
    Json(request): Json<DatabaseTestRequest>,
) -> Result<Json<ApiResponse<DeviceTestConnectionView>>, AppError> {
    #[cfg(unix)]
    {
        crate::service::remote::RemoteService::new(state)
            .test_registered_database(&principal, &request.device_id, &request.protocol)
            .await?;
        Ok(Json(ApiResponse::ok(DeviceTestConnectionView {
            success: true,
            level: "protocol",
            device_id: None,
        })))
    }
    #[cfg(not(unix))]
    {
        let _ = (state, principal, request.device_id, request.protocol);
        Err(AppError::NotImplemented("数据库连接需要 Unix socket"))
    }
}
