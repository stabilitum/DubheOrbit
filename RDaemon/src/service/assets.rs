use axum::http::HeaderMap;
use serde::Serialize;
use std::collections::HashSet;
use uuid::Uuid;

use crate::domain::assets::{
    CredentialCreateRequest, CredentialList, CredentialListQuery, CredentialOptionView,
    CredentialScope, CredentialUpdateRequest, DeviceBatchRequest, DeviceBatchResultView,
    DeviceListQuery, DevicePage, DeviceSaveRequest, DeviceView, NodeRowRecord, NodeSaveRequest,
    NodeUpdateRequest, NodeView,
};
use crate::domain::iam::{AuthorizedPrincipal, IamMutationResultView};
use crate::error::AppError;
use crate::repository::assets::{
    AssetsRepository, CredentialWriteValues, DeviceWriteValues, NodeWriteValues,
};
use crate::security::input::{
    normalize_identifier, normalize_optional_multiline, normalize_required_single_line,
    normalize_ssh_host_key_fingerprint, normalize_ssh_host_key_line,
};
use crate::service::audit::AuditService;
use crate::service::auth::AuthService;
use crate::state::AppState;
use crate::time::now_epoch_millis;

const MAX_ID_BYTES: usize = 64;
const MAX_NAME_BYTES: usize = 255;
const MAX_DESCRIPTION_BYTES: usize = 1000;
const MAX_ENUM_BYTES: usize = 64;
const MAX_USERNAME_BYTES: usize = 255;
const MAX_HOST_BYTES: usize = 255;
const MAX_ADDRESS_BYTES: usize = 255;
const MAX_LOCATION_BYTES: usize = 128;
const MAX_SECRET_BYTES: usize = 100_000;
const MAX_KEYWORD_BYTES: usize = 128;
const MAX_BATCH_IDS: usize = 500;
const MIN_PORT: i32 = 1;
const MAX_PORT: i32 = 65_535;
const DEFAULT_NODE_STATUS: &str = "offline";
const DEFAULT_DEVICE_STATUS: &str = "unknown";
const VIRTUAL_NODE_HOST: &str = "255.255.255.255";
const VIRTUAL_NODE_PORT: i32 = 784;

const CREDENTIAL_CREATED_EVENT: &str = "assets.credential.created";
const CREDENTIAL_UPDATED_EVENT: &str = "assets.credential.updated";
const CREDENTIAL_DELETED_EVENT: &str = "assets.credential.deleted";
const NODE_CREATED_EVENT: &str = "assets.node.created";
const NODE_UPDATED_EVENT: &str = "assets.node.updated";
const NODE_DELETED_EVENT: &str = "assets.node.deleted";
const DEVICE_CREATED_EVENT: &str = "assets.device.created";
const DEVICE_UPDATED_EVENT: &str = "assets.device.updated";
const DEVICE_DELETED_EVENT: &str = "assets.device.deleted";

/// Allowed credential auth types, mirroring the frontend `CredentialAuthType`.
const CREDENTIAL_AUTH_TYPES: [&str; 5] = [
    "password",
    "private_key",
    "telnet_password",
    "negotiate",
    "certificate",
];
/// Allowed device auth modes, mirroring the frontend `DeviceAuthMode`.
const DEVICE_AUTH_TYPES: [&str; 4] = ["none", "password", "private_key", "credential"];
/// Allowed device/credential protocols.
const CREDENTIAL_PROTOCOLS: [&str; 8] =
    ["ssh", "rdp", "vnc", "telnet", "ftp", "sftp", "smb", "winrm"];
const PROTOCOLS: [&str; 9] = [
    "ssh", "rdp", "vnc", "telnet", "ftp", "sftp", "smb", "nfs", "winrm",
];
const NODE_TYPES: [&str; 3] = ["physical", "virtual", "backup"];

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CredentialAuditDetail<'a> {
    action: &'static str,
    credential_id: &'a str,
    protocol: &'a str,
    auth_type: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NodeAuditDetail<'a> {
    action: &'static str,
    node_id: &'a str,
    node_name: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceAuditDetail<'a> {
    action: &'static str,
    device_id: &'a str,
    device_name: &'a str,
    initial_resource_grantee: Option<&'a str>,
    node_id: Option<&'a str>,
}

#[derive(Clone)]
pub struct AssetsService {
    state: AppState,
    repository: AssetsRepository,
}

impl AssetsService {
    pub fn new(state: AppState) -> Self {
        let repository = AssetsRepository::new(state.data_access.database().clone());
        Self { state, repository }
    }

    // 一次提交只发布一次，不把设备标识、连接参数或凭据交给租户级订阅者。
    fn publish_device_change(&self, principal: &AuthorizedPrincipal, action: &str, count: i32) {
        if let Some(tenant) = principal.tenant_id {
            self.state
                .publish_idcl_event(crate::domain::idcl::IdclEvent::new(
                    tenant,
                    "asset.changed",
                    serde_json::json!({ "resource": "device", "action": action, "count": count }),
                ));
        }
    }

    // ---- Credentials -------------------------------------------------------------------------

    pub async fn credential_list(
        &self,
        query: CredentialListQuery,
    ) -> Result<CredentialList, AppError> {
        let keyword = normalize_optional_filter(query.keyword.as_deref(), MAX_KEYWORD_BYTES)?;
        let category = normalize_optional_filter(query.category.as_deref(), MAX_ENUM_BYTES)?;
        let protocol = normalize_optional_filter(query.protocol.as_deref(), MAX_ENUM_BYTES)?;
        if let Some(scope) = query.scope {
            let page = query.page.unwrap_or(1);
            let size = query.page_size.unwrap_or(50);
            if page == 0 || !(1..=200).contains(&size) {
                return Err(AppError::BadRequest("凭据分页参数无效".into()));
            }
            let (total, rows) = self
                .repository
                .credential_page(
                    matches!(scope, CredentialScope::Templates),
                    keyword.as_deref(),
                    category.as_deref(),
                    protocol.as_deref(),
                    i64::from(page - 1) * i64::from(size),
                    i64::from(size),
                )
                .await?;
            return Ok(CredentialList::Page {
                total,
                items: rows
                    .into_iter()
                    .map(CredentialRowRecordExt::into_view)
                    .collect(),
            });
        }
        if query.page.is_some() || query.page_size.is_some() {
            return Err(AppError::BadRequest("分页时必须指定凭据范围".into()));
        }
        let rows = self
            .repository
            .list_credentials(keyword.as_deref(), category.as_deref(), protocol.as_deref())
            .await?;
        Ok(CredentialList::Options(
            rows.into_iter()
                .map(CredentialRowRecordExt::into_view)
                .collect(),
        ))
    }

    /// Creates a credential, encrypting any supplied password/private key at rest.
    pub async fn create_credential(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: CredentialCreateRequest,
    ) -> Result<CredentialOptionView, AppError> {
        // The frontend sends both `type` (required) and an optional `authType`; when present the
        // explicit `authType` wins, otherwise fall back to `type`. Both must resolve to the same
        // allow-listed auth type.
        let auth_type_source = match request.auth_type.as_deref() {
            Some(value) if !value.trim().is_empty() => value,
            _ => request.type_field.as_str(),
        };
        let auth_type = validate_enum(auth_type_source, &CREDENTIAL_AUTH_TYPES, "credential type")?;
        let protocol = match request.protocol.as_deref() {
            Some(value) if !value.trim().is_empty() => {
                validate_asset_protocol(value, &CREDENTIAL_PROTOCOLS, "credential protocol")?
            }
            _ => "ssh".to_string(),
        };
        validate_credential_protocol(&protocol, &auth_type)?;
        let category = normalize_optional_enum(request.category.as_deref(), "credential category")?
            .unwrap_or_else(|| "device-auth".to_string());
        let name = normalize_optional_name(request.name.as_deref())?
            .ok_or_else(|| AppError::BadRequest("credential name is required".to_string()))?;
        let description = normalize_description(request.description.as_deref())?;
        let username =
            normalize_required_single_line(&request.username, "username", MAX_USERNAME_BYTES)?;
        let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::ASSETS_CREDENTIAL_CREATE,
            )
            .await?;

        let (password, private_key) = super::windows_logon::prepare_secrets(
            &auth_type,
            None,
            request.password,
            request.private_key,
        )?;
        let encrypted_password = self.encrypt_optional_secret(password.as_deref())?;
        let encrypted_private_key = self.encrypt_optional_secret(private_key.as_deref())?;

        let mut transaction = self.repository.begin().await?;
        let credential_id = format!("cred-{}", Uuid::new_v4());
        let now = now_epoch_millis();
        self.repository
            .create_credential(
                &mut transaction,
                &CredentialWriteValues {
                    id: &credential_id,
                    category: &category,
                    protocol: &protocol,
                    auth_type: &auth_type,
                    name: &name,
                    description: description.as_deref(),
                    username: &username,
                    encrypted_password: encrypted_password.as_deref(),
                    encrypted_private_key: encrypted_private_key.as_deref(),
                    now_epoch_millis: now,
                },
            )
            .await?;
        let audit_detail = CredentialAuditDetail {
            action: "created",
            credential_id: &credential_id,
            protocol: &protocol,
            auth_type: &auth_type,
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                CREDENTIAL_CREATED_EVENT,
                "asset credential created",
                &credential_id,
                &audit_detail,
            )
            .await?;
        let result = self
            .repository
            .find_credential_in_tx(&mut transaction, &credential_id)
            .await?
            .ok_or(AppError::Internal)?
            .into_view();
        transaction.commit().await?;
        Ok(result)
    }

    /// Updates a credential. Absent secret fields leave stored ciphertext intact; an empty string
    /// clears the stored secret.
    pub async fn update_credential(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        credential_id: &str,
        request: CredentialUpdateRequest,
    ) -> Result<CredentialOptionView, AppError> {
        let credential_id = normalize_identifier(credential_id, "credential id", MAX_ID_BYTES)?;
        // The path id is authoritative; reject a mismatched body id rather than silently ignoring it.
        let body_id = normalize_identifier(&request.id, "credential id", MAX_ID_BYTES)?;
        let targets = credential_targets(&credential_id, &request.additional_ids)?;
        if body_id != credential_id {
            return Err(AppError::BadRequest(
                "credential id in path and body must match".to_string(),
            ));
        }
        let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;

        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::ASSETS_CREDENTIAL_UPDATE,
            )
            .await?;

        let mut transaction = self.repository.begin().await?;
        for target in targets {
            self.update_credential_in_tx(&mut transaction, principal, &target, &request)
                .await?;
        }
        let result = self
            .repository
            .find_credential_in_tx(&mut transaction, &credential_id)
            .await?
            .ok_or(AppError::Internal)?
            .into_view();
        transaction.commit().await?;
        Ok(result)
    }

    async fn update_credential_in_tx(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        principal: &AuthorizedPrincipal,
        credential_id: &str,
        request: &CredentialUpdateRequest,
    ) -> Result<(), AppError> {
        self.repository
            .find_credential_id_for_update(transaction, credential_id)
            .await?
            .ok_or_else(|| AppError::NotFound("credential does not exist".to_string()))?;
        let existing = self
            .repository
            .find_credential_in_tx(transaction, credential_id)
            .await?
            .ok_or(AppError::Internal)?;
        let auth_type = validate_enum(
            request.auth_type.as_deref().unwrap_or(&existing.auth_type),
            &CREDENTIAL_AUTH_TYPES,
            "credential type",
        )?;
        let protocol = validate_asset_protocol(
            request.protocol.as_deref().unwrap_or(&existing.protocol),
            &CREDENTIAL_PROTOCOLS,
            "credential protocol",
        )?;
        if request.protocol.is_some() || request.auth_type.is_some() {
            validate_credential_protocol(&protocol, &auth_type)?;
        }
        let (password, private_key) = super::windows_logon::prepare_secrets(
            &auth_type,
            Some(&existing.auth_type),
            request.password.clone(),
            request.private_key.clone(),
        )?;
        let (overwrite_password, encrypted_password) =
            self.resolve_secret_update(password.as_deref())?;
        let (overwrite_private_key, encrypted_private_key) =
            self.resolve_secret_update(private_key.as_deref())?;
        let category = normalize_required_single_line(
            request.category.as_deref().unwrap_or(&existing.category),
            "credential category",
            MAX_ENUM_BYTES,
        )?;
        let name = normalize_required_single_line(
            request.name.as_deref().unwrap_or(&existing.name),
            "credential name",
            MAX_NAME_BYTES,
        )?;
        let description = normalize_description(
            request
                .description
                .as_deref()
                .or(existing.description.as_deref()),
        )?;
        let username = normalize_required_single_line(
            request.username.as_deref().unwrap_or(&existing.username),
            "username",
            MAX_USERNAME_BYTES,
        )?;
        let now = now_epoch_millis();
        self.repository
            .update_credential(
                transaction,
                &CredentialWriteValues {
                    id: credential_id,
                    category: &category,
                    protocol: &protocol,
                    auth_type: &auth_type,
                    name: &name,
                    description: description.as_deref(),
                    username: &username,
                    encrypted_password: encrypted_password.as_deref(),
                    encrypted_private_key: encrypted_private_key.as_deref(),
                    now_epoch_millis: now,
                },
                overwrite_password,
                overwrite_private_key,
            )
            .await?;
        let audit_detail = CredentialAuditDetail {
            action: "updated",
            credential_id,
            protocol: &protocol,
            auth_type: &auth_type,
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                transaction,
                principal,
                CREDENTIAL_UPDATED_EVENT,
                "asset credential updated",
                credential_id,
                &audit_detail,
            )
            .await?;
        Ok(())
    }

    pub async fn delete_credential(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        credential_id: &str,
        op_token: &str,
        additional_ids: &[String],
    ) -> Result<IamMutationResultView, AppError> {
        let targets = credential_targets(credential_id, additional_ids)?;
        let op_token = normalize_required_single_line(op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::ASSETS_CREDENTIAL_DELETE,
            )
            .await?;

        let mut transaction = self.repository.begin().await?;
        for target in targets {
            self.delete_credential_in_tx(&mut transaction, principal, &target)
                .await?;
        }
        transaction.commit().await?;
        Ok(IamMutationResultView {
            message: "success".into(),
        })
    }

    async fn delete_credential_in_tx(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        principal: &AuthorizedPrincipal,
        credential_id: &str,
    ) -> Result<(), AppError> {
        self.repository
            .find_credential_id_for_update(transaction, credential_id)
            .await?
            .ok_or_else(|| AppError::NotFound("credential does not exist".to_string()))?;
        if self
            .repository
            .credential_in_use_for_update(transaction, credential_id)
            .await?
        {
            return Err(AppError::Conflict(
                "credential is still referenced by devices".to_string(),
            ));
        }
        self.repository
            .delete_credential(transaction, credential_id)
            .await?;
        let audit_detail = CredentialAuditDetail {
            action: "deleted",
            credential_id,
            protocol: "",
            auth_type: "",
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                transaction,
                principal,
                CREDENTIAL_DELETED_EVENT,
                "asset credential deleted",
                credential_id,
                &audit_detail,
            )
            .await?;
        Ok(())
    }

    // ---- Nodes -------------------------------------------------------------------------------

    pub async fn node_list(&self) -> Result<Vec<NodeView>, AppError> {
        let mut nodes: Vec<_> = self
            .repository
            .list_nodes()
            .await?
            .into_iter()
            .map(NodeRowRecord::into_view)
            .collect();
        if let Some(local) = nodes.iter_mut().find(|node| node.id == "node-local") {
            super::local_node::observe(local).await;
        }
        Ok(nodes)
    }

    pub async fn node_detail(&self, node_id: &str) -> Result<NodeView, AppError> {
        let node_id = normalize_identifier(node_id, "node id", MAX_ID_BYTES)?;
        let mut node = self
            .repository
            .find_node(&node_id)
            .await?
            .ok_or_else(|| AppError::NotFound("node does not exist".to_string()))?
            .into_view();
        super::local_node::observe(&mut node).await;
        Ok(node)
    }

    pub async fn create_node(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: NodeSaveRequest,
    ) -> Result<NodeView, AppError> {
        let input = self.validate_node_request(request)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &input.op_token,
                crate::security::op_token_scope::ASSETS_NODE_CREATE,
            )
            .await?;

        let mut transaction = self.repository.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(784, 1)")
            .execute(&mut *transaction)
            .await?;
        let node_id = format!("node-{}", Uuid::new_v4());
        self.validate_relay_node(&mut transaction, &input, &node_id)
            .await?;
        self.repository
            .create_node(
                &mut transaction,
                &NodeWriteValues {
                    id: &node_id,
                    name: &input.name,
                    type_field: &input.type_field,
                    status: DEFAULT_NODE_STATUS,
                    host: &input.host,
                    port: input.port,
                    location: input.location.as_deref(),
                    description: input.description.as_deref(),
                    use_relay: input.use_relay,
                    relay_node_id: input.relay_node_id.as_deref(),
                },
            )
            .await?;
        self.record_node_audit(
            &mut transaction,
            principal,
            NODE_CREATED_EVENT,
            "created",
            &node_id,
            &input.name,
        )
        .await?;
        let result = self
            .repository
            .find_node_in_tx(&mut transaction, &node_id)
            .await?
            .ok_or(AppError::Internal)?
            .into_view();
        transaction.commit().await?;
        Ok(result)
    }

    pub async fn update_node(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        node_id: &str,
        request: NodeUpdateRequest,
    ) -> Result<NodeView, AppError> {
        let node_id = normalize_identifier(node_id, "node id", MAX_ID_BYTES)?;
        let token = match &request {
            NodeUpdateRequest::Full(full) => full.op_token.as_deref().unwrap_or_default(),
            NodeUpdateRequest::Metadata(patch) => &patch.op_token,
        };
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                token,
                crate::security::op_token_scope::ASSETS_NODE_UPDATE,
            )
            .await?;

        let mut transaction = self.repository.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(784, 1)")
            .execute(&mut *transaction)
            .await?;
        self.repository
            .find_node_for_update(&mut transaction, &node_id)
            .await?
            .ok_or_else(|| AppError::NotFound("node does not exist".to_string()))?;
        let existing = self
            .repository
            .find_node_in_tx(&mut transaction, &node_id)
            .await?
            .ok_or_else(|| AppError::NotFound("node does not exist".to_string()))?;
        let mut input = self.validate_node_request(match request {
            NodeUpdateRequest::Full(full) => full,
            NodeUpdateRequest::Metadata(patch) => {
                if patch.location.is_none()
                    && (node_id == "node-local" || patch.description.is_none())
                {
                    return Err(AppError::BadRequest("没有可修改的节点属性".into()));
                }
                NodeSaveRequest {
                    name: existing.name.clone(),
                    type_field: existing.type_field.clone(),
                    host: existing.host.clone(),
                    port: existing.port,
                    location: patch.location.or_else(|| existing.location.clone()),
                    description: patch.description.or_else(|| existing.description.clone()),
                    use_relay: existing.use_relay.unwrap_or(false),
                    relay_node_id: existing.relay_node_id.clone(),
                    op_token: Some(patch.op_token),
                }
            }
        })?;
        if node_id == "node-local" {
            input.name = existing.name;
            input.host = existing.host;
            input.port = existing.port;
            input.description = existing.description;
            input.use_relay = false;
            input.relay_node_id = None;
        }
        if existing.type_field != input.type_field {
            return Err(AppError::BadRequest(
                "node type cannot be changed after creation".to_string(),
            ));
        }
        self.validate_relay_node(&mut transaction, &input, &node_id)
            .await?;
        self.repository
            .update_node(
                &mut transaction,
                &NodeWriteValues {
                    id: &node_id,
                    name: &input.name,
                    type_field: &input.type_field,
                    status: if node_id == "node-local" {
                        "online"
                    } else {
                        DEFAULT_NODE_STATUS
                    },
                    host: &input.host,
                    port: input.port,
                    location: input.location.as_deref(),
                    description: input.description.as_deref(),
                    use_relay: input.use_relay,
                    relay_node_id: input.relay_node_id.as_deref(),
                },
            )
            .await?;
        self.record_node_audit(
            &mut transaction,
            principal,
            NODE_UPDATED_EVENT,
            "updated",
            &node_id,
            &input.name,
        )
        .await?;
        let result = self
            .repository
            .find_node_in_tx(&mut transaction, &node_id)
            .await?
            .ok_or(AppError::Internal)?
            .into_view();
        transaction.commit().await?;
        Ok(result)
    }

    async fn validate_relay_node(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        input: &ValidatedNode,
        node_id: &str,
    ) -> Result<(), AppError> {
        if !input.use_relay {
            return Ok(());
        }
        let relay_id = input
            .relay_node_id
            .as_deref()
            .ok_or_else(|| AppError::BadRequest("relay node id is required".to_string()))?;
        if relay_id == node_id {
            return Err(AppError::BadRequest(
                "node cannot relay through itself".to_string(),
            ));
        }
        let mut cursor = Some(relay_id.to_owned());
        let mut visited = HashSet::from([node_id.to_owned()]);
        while let Some(id) = cursor {
            if !visited.insert(id.clone()) {
                return Err(AppError::BadRequest("中继链不能包含环".into()));
            }
            let relay = self
                .repository
                .find_node_in_tx(transaction, &id)
                .await?
                .ok_or_else(|| AppError::BadRequest("中继物理节点不存在".into()))?;
            if relay.type_field != "physical" {
                return Err(AppError::BadRequest("中继目标必须是物理节点".into()));
            }
            cursor = relay
                .relay_node_id
                .filter(|_| relay.use_relay.unwrap_or(false));
        }
        Ok(())
    }

    pub async fn delete_node(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        node_id: &str,
        op_token: &str,
    ) -> Result<IamMutationResultView, AppError> {
        let node_id = normalize_identifier(node_id, "node id", MAX_ID_BYTES)?;
        let op_token = normalize_required_single_line(op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::ASSETS_NODE_DELETE,
            )
            .await?;

        let mut transaction = self.repository.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(784, 1)")
            .execute(&mut *transaction)
            .await?;
        self.repository
            .find_node_for_update(&mut transaction, &node_id)
            .await?
            .ok_or_else(|| AppError::NotFound("node does not exist".to_string()))?;
        if node_id == "node-local" {
            return Err(AppError::Forbidden("本地节点不可删除".into()));
        }
        if self
            .repository
            .node_in_use_for_update(&mut transaction, &node_id)
            .await?
        {
            return Err(AppError::Conflict(
                "node is still referenced by devices".to_string(),
            ));
        }
        self.repository
            .delete_node(&mut transaction, &node_id)
            .await?;
        self.record_node_audit(
            &mut transaction,
            principal,
            NODE_DELETED_EVENT,
            "deleted",
            &node_id,
            "",
        )
        .await?;
        transaction.commit().await?;
        Ok(IamMutationResultView {
            message: "success".to_string(),
        })
    }

    pub async fn manage_group(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: crate::domain::assets::GroupChange,
    ) -> Result<bool, AppError> {
        let action = validate_enum(
            &request.action,
            &["create", "rename", "update", "delete"],
            "分组操作",
        )?;
        let name = normalize_required_single_line(&request.name, "分组名称", 128)?;
        let target = request
            .target
            .as_deref()
            .map(|value| normalize_required_single_line(value, "新分组名称", 128))
            .transpose()?;
        let cidrs = normalize_cidrs(request.cidrs)?;
        let add = normalize_cidrs(request.add)?;
        let remove = normalize_cidrs(request.remove)?;
        if action == "create" && cidrs.as_ref().is_none_or(|values| values.is_empty()) {
            return Err(AppError::BadRequest("请至少填写一个 CIDR 网段".into()));
        }
        let description = request
            .description
            .as_deref()
            .map(|s| normalize_description(Some(s)).map(Option::unwrap_or_default))
            .transpose()?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &request.op_token,
                crate::security::op_token_scope::ASSETS_GROUP_WRITE,
            )
            .await?;
        let mut tx = self.repository.begin().await?;
        let department = request
            .department_id
            .as_deref()
            .map(|value| normalize_required_single_line(value, "所属部门", 64))
            .transpose()?;
        let parent = request.parent_group_id.map(|id| id.to_string());
        let changed: bool =
            sqlx::query_scalar("SELECT api.manage_device_group_v3($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
                .bind(&action)
                .bind(&name)
                .bind(&target)
                .bind(&cidrs)
                .bind(request.auto_assign)
                .bind(&description)
                .bind(add)
                .bind(remove)
                .bind(&department)
                .bind(&parent)
                .fetch_one(&mut *tx)
                .await
                .map_err(group_write_error)?;
        if !changed {
            return Err(AppError::Conflict("分组不存在或为受保护的默认分组".into()));
        }
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut tx,
                principal,
                "assets.group.changed",
                "设备分组变更",
                "device-groups",
                &serde_json::json!({"action":action,"name":name,"target":target,"departmentId":department,"parentGroupId":parent}),
            )
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    // ---- Devices -----------------------------------------------------------------------------

    pub async fn device_list(&self, mut query: DeviceListQuery) -> Result<DevicePage, AppError> {
        let page = query.page.unwrap_or(1);
        let size = query.page_size.unwrap_or(50);
        query.keyword = normalize_optional_filter(query.keyword.as_deref(), MAX_KEYWORD_BYTES)?;
        query.location = normalize_optional_filter(query.location.as_deref(), MAX_NAME_BYTES)?;
        query.device_type =
            normalize_optional_filter(query.device_type.as_deref(), MAX_ENUM_BYTES)?;
        if page == 0
            || !(1..=200).contains(&size)
            || query
                .status
                .as_deref()
                .is_some_and(|s| !matches!(s, "" | "unknown" | "online" | "offline" | "warning"))
        {
            return Err(AppError::BadRequest("设备列表筛选或分页参数无效".into()));
        }
        let policy = crate::service::device_probe::load_policy(&self.state).await?;
        let offset = i64::from(page - 1) * i64::from(size);
        let (total, rows, can_batch_delete) = self
            .repository
            .list_devices(
                self.state.data_access.read_redis(),
                &query,
                &policy,
                offset,
                i64::from(size),
            )
            .await?;
        let items = rows
            .into_iter()
            .map(|record| {
                let mut view = record.into_view();
                view.probe_config = view.probe_config.restricted(&policy);
                view
            })
            .collect();
        Ok(DevicePage {
            total,
            items,
            can_batch_delete,
        })
    }

    /// 批量编辑逐设备提交。仅修改分组，不覆盖并发写入的连接配置。
    pub async fn update_device_group(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        id: &str,
        group: &str,
        token: &str,
    ) -> Result<DeviceView, AppError> {
        let group = normalize_required_single_line(group, "设备分组", 128)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                token,
                crate::security::op_token_scope::ASSETS_DEVICE_UPDATE,
            )
            .await?;
        let mut transaction = self.repository.begin().await?;
        self.repository
            .find_device_for_update(&mut transaction, id)
            .await?
            .ok_or_else(|| AppError::NotFound("设备不存在".into()))?;
        sqlx::query("SELECT api.assign_device_group($1,$2)")
            .bind(id)
            .bind(&group)
            .execute(&mut *transaction)
            .await
            .map_err(group_write_error)?;
        let result = self
            .repository
            .find_device_in_tx(&mut transaction, id)
            .await?
            .ok_or(AppError::Internal)?
            .into_view();
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                DEVICE_UPDATED_EVENT,
                "设备分组已更新",
                id,
                &serde_json::json!({"deviceId": id, "groupName": group}),
            )
            .await?;
        transaction.commit().await?;
        self.publish_device_change(principal, "grouped", 1);
        Ok(result)
    }

    pub async fn save_device(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: DeviceSaveRequest,
    ) -> Result<DeviceView, AppError> {
        let policy = crate::service::device_probe::load_policy(&self.state).await?;
        if !request.probe_config.valid() {
            return Err(AppError::BadRequest("invalid device probe config".into()));
        }
        let mut probe_config = request.probe_config.restricted(&policy);
        let group = normalize_required_single_line(&request.group_name, "设备分组", 128)?;
        let owner = normalize_optional(request.owner_id.as_deref(), "设备负责人", MAX_ID_BYTES)?;
        let department =
            normalize_optional(request.department_id.as_deref(), "归属部门", MAX_ID_BYTES)?;
        let co_owners = request.co_owner_ids.clone();
        if co_owners.len() > 16
            || (request.id.is_some() && (department.is_some() || !co_owners.is_empty()))
        {
            return Err(AppError::BadRequest(
                "仅在登记时可指定归属部门及最多 16 名协管".into(),
            ));
        }
        let assign_to_self = request.assign_to_self;
        if assign_to_self && request.id.is_some() {
            return Err(AppError::BadRequest("首次资源分配仅适用于新设备".into()));
        }
        let expected_revision = request.expected_revision.clone();
        let system_type = request.system_type.clone();
        let layout = request.layout.clone();
        if let Some(layout) = &layout {
            layout.validate(&request.protocol)?;
            if !layout.methods.iter().any(|m| {
                m.protocol == request.protocol && Some(i32::from(m.port)) == request.ssh_port
            }) || request
                .credential_id
                .as_ref()
                .is_some_and(|id| !layout.accounts.contains(id))
            {
                return Err(AppError::BadRequest("默认连接与设备配置不匹配".into()));
            }
        }
        let mut input = self.validate_device_request(request)?;
        let scope = if input.id.is_some() {
            crate::security::op_token_scope::ASSETS_DEVICE_UPDATE
        } else {
            crate::security::op_token_scope::ASSETS_DEVICE_CREATE
        };
        AuthService::new(self.state.clone())
            .consume_op_token(headers, &input.op_token, scope)
            .await?;

        let mut transaction = self.repository.begin().await?;
        if let Some(id) = input.id.as_deref() {
            self.repository
                .find_device_for_update(&mut transaction, id)
                .await?
                .ok_or_else(|| AppError::NotFound("设备不存在".into()))?;
            let current = self
                .repository
                .find_device_in_tx(&mut transaction, id)
                .await?
                .ok_or(AppError::Internal)?;
            if expected_revision.as_deref() != Some(current.edit_revision().as_str()) {
                return Err(AppError::Conflict(
                    "设备配置已变更，请重新打开属性后编辑".into(),
                ));
            }
            if owner.is_some() && current.owner_id != owner {
                return Err(AppError::Forbidden("请通过所有权转移流程变更负责人".into()));
            }
            // 列表只投影当前策略允许的探测。编辑备注等属性时，保留被全局策略临时屏蔽的设置。
            let previous: crate::device_probe::ProbeConfig =
                serde_json::from_str(&current.probe_config).map_err(AppError::internal_from)?;
            if !policy.tcp {
                probe_config.tcp = previous.tcp;
            }
            if !policy.http {
                probe_config.http = previous.http;
                probe_config.https = previous.https;
                probe_config.http_port = previous.http_port;
            }
            if !policy.arp {
                probe_config.arp = previous.arp;
            }
            if !policy.udp {
                probe_config.udp = previous.udp;
                probe_config.udp_port = previous.udp_port;
            }
            if !policy.syn {
                probe_config.syn = previous.syn;
            }
        }
        if !input.node_id.is_empty() {
            // 节点是共享基础设施；必须锁定当前操作者的明确分配，直到设备及审计一起提交。
            let allowed: bool = sqlx::query_scalar("SELECT api.lock_assigned_device_node($1)")
                .bind(&input.node_id)
                .fetch_one(&mut *transaction)
                .await?;
            if !allowed {
                return Err(AppError::Forbidden("该节点不在当前分配范围内".into()));
            }
        }
        let node = if input.node_id.is_empty() {
            None
        } else {
            Some(
                self.repository
                    .find_node_in_tx(&mut transaction, &input.node_id)
                    .await?
                    .ok_or_else(|| AppError::BadRequest("节点不存在".into()))?,
            )
        };
        // A referenced credential must exist.
        if let Some(credential_id) = input.credential_id.as_deref() {
            let credential = self
                .repository
                .find_credential_in_tx(&mut transaction, credential_id)
                .await?
                .ok_or_else(|| AppError::BadRequest("credential does not exist".to_string()))?;
            if layout.is_some() && credential.protocol != input.protocol {
                return Err(AppError::BadRequest("默认凭据与首选协议不匹配".into()));
            }
        }

        let now = now_epoch_millis();
        let (device_id, event_type, action) = if let Some(id) = input.id.as_deref() {
            if input.auth_type != "none"
                && input.auth_type != "credential"
                && input.encrypted_password.is_none()
            {
                input.credential_id = self
                    .repository
                    .find_device_in_tx(&mut transaction, id)
                    .await?
                    .and_then(|device| device.credential_id);
            }
            (id.to_string(), DEVICE_UPDATED_EVENT, "updated")
        } else {
            (
                format!("dev-{}", Uuid::new_v4()),
                DEVICE_CREATED_EVENT,
                "created",
            )
        };

        if let Some(encrypted_password) = input.encrypted_password.as_deref() {
            // 不改写用户共享凭据；内联密码始终创建独立凭据，与设备写入在同一事务提交。
            let credential_id = format!("cred-{}", Uuid::new_v4());
            self.repository
                .create_credential(
                    &mut transaction,
                    &CredentialWriteValues {
                        id: &credential_id,
                        category: "device-auth",
                        protocol: &input.protocol,
                        auth_type: "password",
                        name: &input.name,
                        description: None,
                        username: input.ssh_username.as_deref().unwrap_or_default(),
                        encrypted_password: Some(encrypted_password),
                        encrypted_private_key: None,
                        now_epoch_millis: now,
                    },
                )
                .await?;
            input.credential_id = Some(credential_id);
        }
        let values = DeviceWriteValues {
            id: &device_id,
            name: &input.name,
            type_field: &input.type_field,
            status: DEFAULT_DEVICE_STATUS,
            ip: Some(input.address.as_str()),
            ssh_port: input.ssh_port,
            ssh_username: input.ssh_username.as_deref(),
            credential_id: input.credential_id.as_deref(),
            auth_type: &input.auth_type,
            protocol: &input.protocol,
            rdp_validate_certificate: input.rdp_validate_certificate,
            ssh_host_key_fingerprint: input.ssh_host_key_fingerprint.as_deref(),
            ssh_host_key_line: input.ssh_host_key_line.as_deref(),
            description: input.description.as_deref(),
            address: Some(input.address.as_str()),
            node_id: node.as_ref().map(|node| node.id.as_str()),
            node_name: node.as_ref().map(|node| node.name.as_str()),
            node_location: node.as_ref().and_then(|node| node.location.as_deref()),
            now_epoch_millis: now,
        };
        if input.id.is_some() {
            self.repository
                .update_device(&mut transaction, &values)
                .await?;
        } else {
            self.repository
                .create_device(
                    &mut transaction,
                    &values,
                    assign_to_self,
                    department.as_deref(),
                    owner.as_deref(),
                    &co_owners,
                )
                .await?;
        }
        sqlx::query("SELECT api.assign_device_group($1,$2)")
            .bind(&device_id)
            .bind(&group)
            .execute(&mut *transaction)
            .await
            .map_err(group_write_error)?;
        if let Some(layout) = &layout {
            let mut payload = serde_json::to_value(layout).map_err(AppError::internal_from)?;
            if let Some(system_type) = system_type {
                payload["systemType"] = serde_json::Value::String(system_type);
            }
            sqlx::query("SELECT api.set_device_layout($1,$2,$3::jsonb)")
                .bind(&device_id)
                .bind(&input.type_field)
                .bind(payload.to_string())
                .execute(&mut *transaction)
                .await
                .map_err(|error| match &error {
                    sqlx::Error::Database(db) if db.is_foreign_key_violation() => {
                        AppError::Conflict("设备平台或凭据不存在，请刷新后重试".into())
                    }
                    sqlx::Error::Database(db) if db.code().as_deref() == Some("42501") => {
                        AppError::Forbidden("无权绑定所选凭据".into())
                    }
                    sqlx::Error::Database(db) if db.code().as_deref() == Some("23514") => {
                        AppError::BadRequest(
                            "连接选型与系统类型或设备凭据不匹配，请刷新后重选".into(),
                        )
                    }
                    _ => error.into(),
                })?;
        }
        self.repository
            .set_probe_config(&mut transaction, &device_id, &probe_config)
            .await?;
        let audit_detail = DeviceAuditDetail {
            action,
            device_id: &device_id,
            device_name: &input.name,
            initial_resource_grantee: assign_to_self.then_some(principal.user_id.as_str()),
            node_id: node.as_ref().map(|node| node.id.as_str()),
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                event_type,
                "asset device changed",
                &device_id,
                &audit_detail,
            )
            .await?;
        let result = self
            .repository
            .find_device_in_tx(&mut transaction, &device_id)
            .await?
            .ok_or(AppError::Internal)?
            .into_view();
        transaction.commit().await?;
        self.publish_device_change(principal, action, 1);
        Ok(result)
    }

    /// 主库删除、审计和 SNMP 清理任务同时提交。执行面最终确认前可安全重试。
    pub async fn device_batch(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: DeviceBatchRequest,
    ) -> Result<DeviceBatchResultView, AppError> {
        let action = validate_enum(&request.action, &["group", "delete"], "batch action")?;
        let group = match (action.as_str(), request.group_name.as_deref()) {
            ("group", Some(group)) => Some(normalize_required_single_line(group, "设备分组", 128)?),
            ("delete", None) => None,
            _ => return Err(AppError::BadRequest("批量操作与分组参数不匹配".into())),
        };
        let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;
        if request.ids.is_empty() || request.ids.len() > MAX_BATCH_IDS {
            return Err(AppError::BadRequest(
                "batch id count is out of range".to_string(),
            ));
        }
        let mut seen = HashSet::new();
        let mut device_ids = Vec::new();
        for id in &request.ids {
            let normalized = normalize_identifier(id, "device id", MAX_ID_BYTES)?;
            if !seen.insert(normalized.clone()) {
                return Err(AppError::BadRequest("不能重复选择设备".into()));
            }
            device_ids.push(normalized);
        }
        let deleting = action == "delete";
        let scope = if deleting {
            crate::security::op_token_scope::ASSETS_DEVICE_BATCH_DELETE
        } else {
            crate::security::op_token_scope::ASSETS_DEVICE_UPDATE
        };
        AuthService::new(self.state.clone())
            .consume_op_token(headers, &op_token, scope)
            .await?;
        let mut transaction = self.repository.begin().await?;
        let count: i32 = sqlx::query_scalar("SELECT api.batch_assigned_devices($1,$2,$3)")
            .bind(&device_ids)
            .bind(&action)
            .bind(&group)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|error| match &error {
                sqlx::Error::Database(db) if db.code().as_deref() == Some("42501") => {
                    AppError::Forbidden("无权执行该批量操作".into())
                }
                sqlx::Error::Database(db) if db.code().as_deref() == Some("P0002") => {
                    AppError::NotFound("所选设备不存在或未获授权".into())
                }
                sqlx::Error::Database(db) if db.constraint() == Some("device_has_open_session") => {
                    AppError::Conflict("设备仍有在途会话，请断开连接后重试".into())
                }
                _ => group_write_error(error),
            })?;
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                if deleting {
                    DEVICE_DELETED_EVENT
                } else {
                    DEVICE_UPDATED_EVENT
                },
                if deleting {
                    "批量删除设备"
                } else {
                    "批量修改设备分组"
                },
                &principal.user_id,
                &serde_json::json!({"deviceIds":device_ids,"groupName":group}),
            )
            .await?;
        transaction.commit().await?;
        self.publish_device_change(
            principal,
            if deleting { "deleted" } else { "grouped" },
            count,
        );
        Ok(DeviceBatchResultView {
            action,
            success: i64::from(count),
            fail: 0,
            timeout: 0,
        })
    }

    // ---- Shared helpers ----------------------------------------------------------------------

    /// Encrypts an optional secret when non-empty; returns None to leave the column NULL.
    fn encrypt_optional_secret(&self, secret: Option<&str>) -> Result<Option<String>, AppError> {
        match secret {
            Some(value) if !value.is_empty() => {
                if value.len() > MAX_SECRET_BYTES {
                    return Err(AppError::BadRequest(
                        "credential secret is too large".to_string(),
                    ));
                }
                Ok(Some(
                    self.state
                        .credential_cipher
                        .encrypt(value)
                        .map_err(AppError::from)?,
                ))
            }
            _ => Ok(None),
        }
    }

    /// Resolves an update-path secret field into `(overwrite, ciphertext)`:
    /// - `None` (field absent) → do not touch the stored value.
    /// - `Some("")` → overwrite with NULL (clear the secret).
    /// - `Some(value)` → overwrite with fresh ciphertext.
    fn resolve_secret_update(
        &self,
        secret: Option<&str>,
    ) -> Result<(bool, Option<String>), AppError> {
        match secret {
            None => Ok((false, None)),
            Some("") => Ok((true, None)),
            Some(value) => {
                if value.len() > MAX_SECRET_BYTES {
                    return Err(AppError::BadRequest(
                        "credential secret is too large".to_string(),
                    ));
                }
                Ok((
                    true,
                    Some(
                        self.state
                            .credential_cipher
                            .encrypt(value)
                            .map_err(AppError::from)?,
                    ),
                ))
            }
        }
    }

    fn validate_node_request(&self, request: NodeSaveRequest) -> Result<ValidatedNode, AppError> {
        let name = normalize_required_single_line(&request.name, "node name", MAX_NAME_BYTES)?;
        let type_field = validate_enum(&request.type_field, &NODE_TYPES, "node type")?;
        let is_virtual = type_field == "virtual";
        let host = if is_virtual {
            VIRTUAL_NODE_HOST.to_string()
        } else {
            normalize_required_single_line(&request.host, "node host", MAX_HOST_BYTES)?
        };
        let port = if is_virtual {
            VIRTUAL_NODE_PORT
        } else if request.port < MIN_PORT || request.port > MAX_PORT {
            return Err(AppError::BadRequest(
                "node port is out of range".to_string(),
            ));
        } else {
            request.port
        };
        let location = normalize_optional(
            request.location.as_deref(),
            "node location",
            MAX_LOCATION_BYTES,
        )?;
        let description = normalize_description(request.description.as_deref())?;
        let relay_node_id = match request.relay_node_id.as_deref() {
            Some(value) if !value.trim().is_empty() => {
                Some(normalize_identifier(value, "relay node id", MAX_ID_BYTES)?)
            }
            _ => None,
        };
        if request.use_relay && type_field != "physical" {
            return Err(AppError::BadRequest("只有物理节点可使用中继".into()));
        }
        if request.use_relay && relay_node_id.is_none() {
            return Err(AppError::BadRequest(
                "relay node id is required when use relay is enabled".to_string(),
            ));
        }
        let op_token = normalize_required_single_line(
            request.op_token.as_deref().unwrap_or_default(),
            "op token",
            512,
        )?;
        Ok(ValidatedNode {
            name,
            type_field,
            host,
            port,
            location,
            description,
            use_relay: request.use_relay,
            relay_node_id: relay_node_id.filter(|_| request.use_relay),
            op_token,
        })
    }

    fn validate_device_request(
        &self,
        request: DeviceSaveRequest,
    ) -> Result<ValidatedDevice, AppError> {
        let id = match request.id {
            Some(value) if value.trim().is_empty() => None,
            Some(value) => Some(normalize_identifier(&value, "device id", MAX_ID_BYTES)?),
            None => None,
        };
        let name = normalize_required_single_line(&request.name, "device name", MAX_NAME_BYTES)?;
        let type_field = normalize_required_single_line(&request.type_field, "设备平台", 64)?;
        let address =
            normalize_required_single_line(&request.address, "device address", MAX_ADDRESS_BYTES)?;
        let protocol = validate_asset_protocol(&request.protocol, &PROTOCOLS, "device protocol")?;
        let node_id = if request.node_id.trim().is_empty() {
            String::new()
        } else {
            normalize_identifier(&request.node_id, "node id", MAX_ID_BYTES)?
        };
        let auth_type = validate_enum(&request.auth_type, &DEVICE_AUTH_TYPES, "device auth type")?;
        let ssh_username = normalize_optional(
            request.ssh_username.as_deref(),
            "ssh username",
            MAX_USERNAME_BYTES,
        )?;
        let description = normalize_description(request.description.as_deref())?;
        let ssh_port = match request.ssh_port {
            Some(port) if !(MIN_PORT..=MAX_PORT).contains(&port) => {
                return Err(AppError::BadRequest(
                    "device ssh port is out of range".to_string(),
                ));
            }
            other => other,
        };
        // Credential auth mode requires a credential id; other modes ignore it.
        let credential_id = match request.credential_id.as_deref() {
            Some(value) if !value.trim().is_empty() => {
                Some(normalize_identifier(value, "credential id", MAX_ID_BYTES)?)
            }
            _ => None,
        };
        if (auth_type == "none") != (protocol == "nfs")
            || (protocol == "nfs"
                && (credential_id.is_some()
                    || request
                        .ssh_password
                        .as_deref()
                        .is_some_and(|p| !p.is_empty())))
        {
            return Err(AppError::BadRequest("NFS 不使用设备登录凭据".into()));
        }
        if auth_type == "credential" && credential_id.is_none() {
            return Err(AppError::BadRequest(
                "credential id is required for credential auth mode".to_string(),
            ));
        }
        let encrypted_password = encrypt_device_password(
            &self.state.credential_cipher,
            &auth_type,
            &protocol,
            id.is_none(),
            ssh_username.as_deref(),
            request.ssh_password.as_deref(),
        )?;
        // SSH host-key pin is normalized at the write seam. Gateway/guacd consumes the known_hosts
        // public-key line and fails closed before it receives any device credential.
        let normalized_fingerprint = normalize_ssh_host_key_fingerprint(
            request.ssh_host_key_fingerprint.as_deref().unwrap_or(""),
        )?;
        let normalized_line =
            normalize_ssh_host_key_line(request.ssh_host_key_line.as_deref().unwrap_or(""))?;
        let has_ssh = protocol == "ssh"
            || request
                .layout
                .as_ref()
                .is_some_and(|l| l.methods.iter().any(|m| m.protocol == "ssh"));
        let (ssh_host_key_fingerprint, ssh_host_key_line) =
            resolve_ssh_host_key(has_ssh, normalized_fingerprint, normalized_line)?;
        let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;
        Ok(ValidatedDevice {
            id,
            name,
            type_field,
            address,
            protocol,
            node_id,
            ssh_port,
            ssh_username,
            auth_type,
            credential_id,
            encrypted_password,
            rdp_validate_certificate: request.rdp_validate_certificate.unwrap_or(true),
            ssh_host_key_fingerprint,
            ssh_host_key_line,
            description,
            op_token,
        })
    }

    async fn record_node_audit(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        principal: &AuthorizedPrincipal,
        event_type: &'static str,
        action: &'static str,
        node_id: &str,
        node_name: &str,
    ) -> Result<(), AppError> {
        let audit_detail = NodeAuditDetail {
            action,
            node_id,
            node_name,
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                transaction,
                principal,
                event_type,
                "asset node changed",
                node_id,
                &audit_detail,
            )
            .await
    }
}

struct ValidatedNode {
    name: String,
    type_field: String,
    host: String,
    port: i32,
    location: Option<String>,
    description: Option<String>,
    use_relay: bool,
    relay_node_id: Option<String>,
    op_token: String,
}

/// 决定一台设备最终保存的 SSH host-key 形态。
///
/// Gateway 只向 guacd 下发 OpenSSH `known_hosts` 公钥行；摘要从公钥派生用于展示，不参与
/// 连接授权。SSH 缺少公钥行时拒绝保存，避免 guacd 的 fail-open 行为绕过主机身份校验。
/// 所有连接方式均不含 SSH 时才清空；切换首选协议不改变同一 SSH 端点的身份。
pub(crate) fn resolve_ssh_host_key(
    has_ssh: bool,
    fingerprint: Option<String>,
    line: Option<String>,
) -> Result<(Option<String>, Option<String>), AppError> {
    if !has_ssh {
        return Ok((None, None));
    }
    let Some(line) = line else {
        return Err(AppError::BadRequest(
            "ssh host key line (known_hosts form) is required for ssh devices".to_string(),
        ));
    };
    let digest = super::remote::ssh_key_digest(&line)?;
    if fingerprint.is_some_and(|given| given != digest && given != format!("{digest}=")) {
        return Err(AppError::BadRequest("SSH 主机指纹与公钥不一致".to_string()));
    }
    Ok((Some(digest), Some(line)))
}

struct ValidatedDevice {
    id: Option<String>,
    name: String,
    type_field: String,
    address: String,
    protocol: String,
    node_id: String,
    ssh_port: Option<i32>,
    ssh_username: Option<String>,
    auth_type: String,
    credential_id: Option<String>,
    encrypted_password: Option<String>,
    rdp_validate_certificate: bool,
    ssh_host_key_fingerprint: Option<String>,
    /// 同一 host key 的 known_hosts 形态；guacd 传输消费它（摘要无法反推公钥）。
    ssh_host_key_line: Option<String>,
    description: Option<String>,
    op_token: String,
}

/// 复用凭据加密边界；密码原样保留空白，编辑空密码表示不替换，凭据模式忽略内联密码。
fn encrypt_device_password(
    cipher: &crate::security::cipher::CredentialCipher,
    auth_type: &str,
    protocol: &str,
    creating: bool,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<Option<String>, AppError> {
    if auth_type == "credential" {
        return Ok(None);
    }
    let password = password.filter(|value| !value.is_empty());
    if let Some(value) = password {
        if value.len() > MAX_SECRET_BYTES || (protocol != "vnc" && username.is_none()) {
            return Err(AppError::BadRequest(
                "invalid device credential".to_string(),
            ));
        }
        return Ok(Some(cipher.encrypt(value).map_err(AppError::from)?));
    }
    if creating && auth_type == "password" {
        return Err(AppError::BadRequest(
            "device password is required".to_string(),
        ));
    }
    Ok(None)
}

/// Extension to keep the `into_view` call readable in iterator chains.
fn credential_targets(primary: &str, additional: &[String]) -> Result<Vec<String>, AppError> {
    if additional.len() >= MAX_BATCH_IDS {
        return Err(AppError::BadRequest("批量凭据数量超过上限".into()));
    }
    let mut targets = std::iter::once(primary)
        .chain(additional.iter().map(String::as_str))
        .map(|id| normalize_identifier(id, "credential id", MAX_ID_BYTES))
        .collect::<Result<Vec<_>, _>>()?;
    targets.sort_unstable();
    if targets.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(AppError::BadRequest("批量凭据编号不能重复".into()));
    }
    Ok(targets)
}

trait CredentialRowRecordExt {
    fn into_view(self) -> CredentialOptionView;
}

impl CredentialRowRecordExt for crate::domain::assets::CredentialRowRecord {
    fn into_view(self) -> CredentialOptionView {
        crate::domain::assets::CredentialRowRecord::into_view(self)
    }
}

/// Validates a value against a fixed allow-list of enum strings.
fn validate_credential_protocol(protocol: &str, auth_type: &str) -> Result<(), AppError> {
    if (auth_type == "private_key" && !matches!(protocol, "ssh" | "sftp"))
        || (auth_type == "telnet_password" && protocol != "telnet")
        || (matches!(auth_type, "negotiate" | "certificate") && protocol != "rdp")
    {
        return Err(AppError::BadRequest("认证方式与接入协议不匹配".into()));
    }
    Ok(())
}

fn validate_asset_protocol(
    value: &str,
    allowed: &[&str],
    field: &'static str,
) -> Result<String, AppError> {
    if crate::database_catalog::network_profile(value.trim()).is_some() {
        return Ok(value.trim().to_owned());
    }
    validate_enum(value, allowed, field)
}

fn validate_enum(value: &str, allowed: &[&str], field: &'static str) -> Result<String, AppError> {
    let trimmed = value.trim();
    if allowed.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(AppError::BadRequest(format!("invalid {field}")))
    }
}

fn normalize_cidrs(items: Option<Vec<String>>) -> Result<Option<Vec<String>>, AppError> {
    let Some(items) = items else { return Ok(None) };
    if items.len() > 40 {
        return Err(AppError::BadRequest("每组最多 40 个网段".into()));
    }
    let mut networks = Vec::new();
    for item in items {
        let invalid = || AppError::BadRequest("无效 CIDR 网段".into());
        let (ip, prefix) = item.trim().split_once('/').ok_or_else(invalid)?;
        let ip: std::net::IpAddr = ip.parse().map_err(|_| invalid())?;
        let prefix: u32 = prefix.parse().map_err(|_| invalid())?;
        let network = match ip {
            std::net::IpAddr::V4(ip) if prefix <= 32 => std::net::Ipv4Addr::from(
                u32::from(ip) & u32::MAX.checked_shl(32 - prefix).unwrap_or(0),
            )
            .to_string(),
            std::net::IpAddr::V6(ip) if prefix <= 128 => std::net::Ipv6Addr::from(
                u128::from(ip) & u128::MAX.checked_shl(128 - prefix).unwrap_or(0),
            )
            .to_string(),
            _ => return Err(invalid()),
        };
        let cidr = format!("{network}/{prefix}");
        if !networks.contains(&cidr) {
            networks.push(cidr);
        }
    }
    Ok(Some(networks))
}

fn group_write_error(error: sqlx::Error) -> AppError {
    match &error {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            AppError::Conflict("分组已存在".into())
        }
        sqlx::Error::Database(db) if db.is_foreign_key_violation() => {
            AppError::Conflict("分组不存在或仍被设备使用".into())
        }
        sqlx::Error::Database(db) if db.code().as_deref() == Some("23514") => {
            AppError::BadRequest("分组属性无效；每组最多 40 个网段".into())
        }
        _ => error.into(),
    }
}

fn normalize_optional(
    value: Option<&str>,
    field: &'static str,
    max_bytes: usize,
) -> Result<Option<String>, AppError> {
    match value {
        Some(raw) if !raw.trim().is_empty() => {
            Ok(Some(normalize_required_single_line(raw, field, max_bytes)?))
        }
        _ => Ok(None),
    }
}

fn normalize_optional_name(value: Option<&str>) -> Result<Option<String>, AppError> {
    normalize_optional(value, "name", MAX_NAME_BYTES)
}

fn normalize_optional_enum(
    value: Option<&str>,
    field: &'static str,
) -> Result<Option<String>, AppError> {
    normalize_optional(value, field, MAX_ENUM_BYTES)
}

fn normalize_description(value: Option<&str>) -> Result<Option<String>, AppError> {
    match value {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(normalize_optional_multiline(
            raw,
            "description",
            MAX_DESCRIPTION_BYTES,
        )?)),
        _ => Ok(None),
    }
}

/// Normalizes an optional query-string filter value.
fn normalize_optional_filter(
    value: Option<&str>,
    max_bytes: usize,
) -> Result<Option<String>, AppError> {
    match value {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(normalize_required_single_line(
            raw, "filter", max_bytes,
        )?)),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_device_password_is_encrypted_and_empty_edit_preserves_binding() {
        let cipher = crate::security::cipher::CredentialCipher::from_secret(
            "test-device-password-encryption-secret-32-bytes",
        )
        .unwrap();
        let encrypted = encrypt_device_password(
            &cipher,
            "password",
            "rdp",
            true,
            Some("DOMAIN\\user"),
            Some(" secret "),
        )
        .unwrap()
        .unwrap();
        assert_ne!(encrypted, " secret ");
        assert_eq!(cipher.decrypt(&encrypted).unwrap(), " secret ");
        assert!(
            encrypt_device_password(&cipher, "password", "rdp", true, Some("user"), None).is_err()
        );
        assert!(
            encrypt_device_password(&cipher, "password", "rdp", false, Some("user"), Some(""))
                .unwrap()
                .is_none()
        );
        assert!(
            encrypt_device_password(&cipher, "credential", "rdp", true, None, Some("ignored"))
                .unwrap()
                .is_none()
        );
        assert!(
            encrypt_device_password(&cipher, "password", "rdp", true, None, Some("value")).is_err()
        );
        assert!(
            encrypt_device_password(&cipher, "password", "vnc", true, None, Some("value")).is_ok()
        );
        assert!(
            encrypt_device_password(
                &cipher,
                "password",
                "rdp",
                true,
                Some("user"),
                Some(&"x".repeat(MAX_SECRET_BYTES + 1))
            )
            .is_err()
        );
    }

    #[test]
    fn validates_enum_allow_list() {
        assert_eq!(
            validate_enum(" ssh ", &PROTOCOLS, "protocol").unwrap(),
            "ssh"
        );
        assert!(validate_enum("carrier-pigeon", &PROTOCOLS, "protocol").is_err());
    }

    #[test]
    fn ssh_devices_require_a_known_hosts_key_line() {
        let line = Some(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
                .to_string(),
        );
        let digest = "ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA";
        for supplied in [None, Some(digest.into()), Some(format!("{digest}="))] {
            assert_eq!(
                resolve_ssh_host_key(true, supplied, line.clone()).unwrap(),
                (Some(digest.into()), line.clone())
            );
        }
        assert!(resolve_ssh_host_key(true, Some("different".into()), line).is_err());
        assert!(resolve_ssh_host_key(true, None, None).is_err());
        assert!(resolve_ssh_host_key(true, None, Some("ssh-ed25519 x".into())).is_err());
    }

    #[test]
    fn non_ssh_devices_carry_no_host_key() {
        // 非 SSH 协议没有 SSH 主机密钥概念：既不要求，也不应残留旧值。
        let resolved = resolve_ssh_host_key(
            false,
            Some("abcDEF012+/xyz".to_string()),
            Some("ssh-rsa AAAAB3NzaC1yc2EAAAA".to_string()),
        )
        .expect("rdp must not require a host key");
        assert_eq!(resolved, (None, None));
    }

    #[test]
    fn credential_auth_types_match_frontend() {
        for mode in ["certificate", "negotiate"] {
            assert!(validate_credential_protocol("rdp", mode).is_ok());
            assert!(validate_credential_protocol("smb", mode).is_err());
        }
        for value in [
            "private_key",
            "password",
            "telnet_password",
            "certificate",
            "negotiate",
        ] {
            assert!(validate_enum(value, &CREDENTIAL_AUTH_TYPES, "type").is_ok());
        }
        assert!(validate_enum("credential", &CREDENTIAL_AUTH_TYPES, "type").is_err());
    }
}
