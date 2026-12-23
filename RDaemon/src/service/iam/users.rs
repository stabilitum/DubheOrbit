//! IAM 用户创建、凭据变更与删除。
use super::*;

impl IamService {
    /// Creates or updates one user atomically (admin path).
    ///
    /// Mirrors the role write chain: validate → consume op-token → transaction → lock target →
    /// built-in/bootstrap guards → group/role validation → write identity + password + group +
    /// roles + resources → in-transaction audit → commit → return the resulting row view.
    ///
    /// Security:
    /// - A bootstrap administrator target is closed: only username (and password when supplied)
    ///   may change; group, roles, resources, status, email, and phone are ignored server-side.
    /// - This endpoint never creates or promotes a bootstrap administrator.
    /// - Every write bumps `authz_version` so live sessions re-authenticate on the next request.
    pub async fn save_user(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: UserSaveRequest,
    ) -> Result<UserRowView, AppError> {
        let input = validate_user_save_request(request)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &input.op_token,
                crate::security::op_token_scope::USAGE_USER_WRITE,
            )
            .await?;

        let prepared = if let Some(password) = input.password.as_deref() {
            let target = if let Some(id) = input.id.as_deref() {
                let mut lookup = self.repository.begin().await?;
                let user = self
                    .repository
                    .find_user_for_update(&mut lookup, id)
                    .await?
                    .ok_or_else(|| AppError::NotFound("用户不存在".into()))?;
                lookup.commit().await?;
                Some((id, user.authz_version))
            } else {
                None
            };
            Some(
                self.credential_commit()
                    .prepare_password(&input.username, password, target)
                    .await?,
            )
        } else {
            None
        };
        let mut transaction = self.state.data_access.database().identity_write().await?;

        let existing = if let Some(user_id) = input.id.as_deref() {
            Some(
                self.repository
                    .find_user_for_update(&mut transaction, user_id)
                    .await?
                    .ok_or_else(|| AppError::NotFound("user does not exist".to_string()))?,
            )
        } else {
            None
        };

        // Bootstrap-admin closure: only username and password may be edited; all other fields are
        // ignored regardless of the request body.
        if let Some(user) = existing.as_ref().filter(|user| user.is_bootstrap_admin()) {
            self.repository
                .update_user_username(
                    &mut transaction,
                    &user.id,
                    &input.username,
                    now_epoch_millis(),
                )
                .await?;
            let audit_detail = UserMutationAuditDetail {
                action: "updated",
                user_id: &user.id,
                target_username: &input.username,
                group_id: None,
                status: None,
                role_count: None,
                resource_count: None,
            };
            AuditService::new(self.state.clone())
                .record_iam_mutation_in_transaction(
                    &mut transaction,
                    principal,
                    USER_UPDATED_EVENT,
                    "IAM user changed",
                    &user.id,
                    &audit_detail,
                )
                .await?;
            let user_id = user.id.clone();
            if let Some(password) = prepared {
                self.credential_commit()
                    .commit_password(transaction, &user_id, password)
                    .await?;
            } else {
                self.credential_commit()
                    .commit_advances(
                        transaction,
                        vec![CredentialAdvance {
                            principal_id: user_id.clone(),
                            current_version: user.authz_version,
                        }],
                    )
                    .await?;
            }
            return self.user_detail(&user_id).await;
        }

        // Roles require a group: a role binding carries a NOT NULL group_id. Reject role selections
        // without a target group before touching the database.
        if !input.role_ids.is_empty() && input.group_id.is_none() {
            return Err(AppError::BadRequest(
                "roles require a target user group".to_string(),
            ));
        }

        // Validate the target group and that every selected role is assignable within it.
        if let Some(group_id) = input.group_id.as_deref() {
            let group = self
                .repository
                .find_role_group_for_update(&mut transaction, group_id)
                .await?
                .ok_or_else(|| AppError::BadRequest("user group does not exist".to_string()))?;
            if !group.allow_member_bind {
                return Err(AppError::Forbidden(
                    "user group does not allow member binding".to_string(),
                ));
            }
            if !input.role_ids.is_empty() {
                let assignable_roles = self
                    .repository
                    .list_role_options(&mut transaction, &group.id, &input.role_ids)
                    .await?
                    .into_iter()
                    .filter(|role| role.group_id == group.id)
                    .map(|role| role.id)
                    .collect::<HashSet<_>>();
                for role_id in &input.role_ids {
                    if !assignable_roles.contains(role_id) {
                        return Err(AppError::BadRequest(
                            "role does not belong to the target user group".to_string(),
                        ));
                    }
                }
            }
        }

        let now = now_epoch_millis();
        let (user_id, action, event_type) = if let Some(user) = existing.as_ref() {
            self.repository
                .update_user_admin(
                    &mut transaction,
                    &AdminUserUpdateValues {
                        id: &user.id,
                        username: &input.username,
                        email: input.email.as_deref(),
                        phone: input.phone.as_deref(),
                        status: input.status,
                        now_epoch_millis: now,
                    },
                )
                .await?;
            (user.id.clone(), "updated", USER_UPDATED_EVENT)
        } else {
            // Create requires a password (enforced by the validator) and a fresh id.
            let user_id = format!("user-{}", Uuid::new_v4());
            self.repository
                .create_user_admin(
                    &mut transaction,
                    &AdminUserWriteValues {
                        id: &user_id,
                        username: &input.username,
                        email: input.email.as_deref(),
                        phone: input.phone.as_deref(),
                        status: input.status,
                        now_epoch_millis: now,
                    },
                )
                .await?;
            (user_id, "created", USER_CREATED_EVENT)
        };

        // Replace group membership, role bindings, and resources to match the request.
        self.repository
            .replace_user_primary_group(&mut transaction, &user_id, input.group_id.as_deref(), now)
            .await?;
        if let Some(group_id) = input.group_id.as_deref() {
            self.repository
                .replace_user_role_bindings(
                    &mut transaction,
                    &user_id,
                    &input.role_ids,
                    group_id,
                    now,
                )
                .await?;
        } else {
            self.repository
                .replace_user_role_bindings(&mut transaction, &user_id, &[], "", now)
                .await?;
        }
        self.repository
            .replace_user_resources(&mut transaction, &user_id, &input.resource_ids)
            .await?;

        let audit_detail = UserMutationAuditDetail {
            action,
            user_id: &user_id,
            target_username: &input.username,
            group_id: input.group_id.as_deref(),
            status: Some(input.status),
            role_count: Some(input.role_ids.len()),
            resource_count: Some(input.resource_ids.len()),
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                event_type,
                "IAM user changed",
                &user_id,
                &audit_detail,
            )
            .await?;
        if let Some(user) = existing {
            if let Some(password) = prepared {
                self.credential_commit()
                    .commit_password(transaction, &user_id, password)
                    .await?;
            } else {
                self.credential_commit()
                    .commit_advances(
                        transaction,
                        vec![CredentialAdvance {
                            principal_id: user.id,
                            current_version: user.authz_version,
                        }],
                    )
                    .await?;
            }
        } else {
            self.credential_commit()
                .commit_create(
                    transaction,
                    CredentialCreate {
                        principal_id: user_id.clone(),
                        password: prepared.ok_or(AppError::Internal)?,
                    },
                )
                .await?;
        }
        self.user_detail(&user_id).await
    }

    /// Toggles one non-bootstrap user's enabled flag atomically.
    pub async fn update_user_status(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        user_id: &str,
        request: UserStatusUpdateRequest,
    ) -> Result<bool, AppError> {
        let user_id = normalize_identifier(user_id, "user id", MAX_USER_ID_BYTES)?;
        let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::USAGE_USER_STATUS_UPDATE,
            )
            .await?;

        let mut transaction = self.state.data_access.database().identity_write().await?;
        let user = self
            .repository
            .find_department_user_target(
                &mut transaction,
                &user_id,
                "PATCH:/api/v1/usage/users/{id}/status",
            )
            .await?
            .ok_or_else(|| AppError::NotFound("user does not exist".to_string()))?;
        if user.status == request.status {
            return Ok(true);
        }
        self.repository
            .set_user_status(
                &mut transaction,
                &user.id,
                request.status,
                now_epoch_millis(),
            )
            .await?;
        let audit_detail = UserMutationAuditDetail {
            action: "status_updated",
            user_id: &user.id,
            target_username: &user.username,
            group_id: None,
            status: Some(request.status),
            role_count: None,
            resource_count: None,
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                USER_STATUS_UPDATED_EVENT,
                "IAM user status changed",
                &user.id,
                &audit_detail,
            )
            .await?;
        self.credential_commit()
            .commit_advances(
                transaction,
                vec![CredentialAdvance {
                    principal_id: user.id,
                    current_version: user.authz_version,
                }],
            )
            .await?;

        Ok(true)
    }

    /// Resets one non-bootstrap user's password to a freshly generated random value, returned
    /// exactly once. Bumps `authz_version` so the user must re-authenticate.
    pub async fn reset_user_password(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        user_id: &str,
        op_token: &str,
        new_password: Option<String>,
    ) -> Result<ResetPasswordResultView, AppError> {
        let user_id = normalize_identifier(user_id, "user id", MAX_USER_ID_BYTES)?;
        let op_token = normalize_required_single_line(op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::USAGE_USER_PASSWORD_RESET,
            )
            .await?;

        // 旧调用方需要领取随机密码；调用方提供的密码不再回传。
        let generated = new_password.is_none();
        let plain_password = match new_password {
            Some(password) => {
                validate_password_strength(&password)?;
                password
            }
            None => format!(
                "A1!{}",
                crate::security::crypto::generate_url_token(RESET_PASSWORD_TOKEN_BYTES)
                    .map_err(AppError::from)?
            ),
        };

        let mut transaction = self.state.data_access.database().identity_write().await?;
        let user = self
            .repository
            .find_department_user_target(
                &mut transaction,
                &user_id,
                "POST:/api/v1/usage/users/{id}/reset-password",
            )
            .await?
            .ok_or_else(|| AppError::NotFound("user does not exist".to_string()))?;
        if user.is_bootstrap_admin() {
            return Err(AppError::Forbidden(
                "bootstrap administrator password cannot be reset here".to_string(),
            ));
        }
        transaction.commit().await?;
        let prepared = self
            .credential_commit()
            .prepare_password(
                &user.username,
                &plain_password,
                Some((&user.id, user.authz_version)),
            )
            .await?;
        let mut transaction = self.state.data_access.database().identity_write().await?;
        let current = self
            .repository
            .find_department_user_target(
                &mut transaction,
                &user_id,
                "POST:/api/v1/usage/users/{id}/reset-password",
            )
            .await?
            .ok_or_else(|| AppError::NotFound("用户不存在或不可管理".into()))?;
        if current.is_bootstrap_admin() || current.authz_version != user.authz_version {
            return Err(AppError::Conflict("账号已变更，请刷新".into()));
        }
        self.repository
            .touch_user_authz(&mut transaction, &user.id, now_epoch_millis())
            .await?;
        let audit_detail = UserMutationAuditDetail {
            action: "password_reset",
            user_id: &user.id,
            target_username: &user.username,
            group_id: None,
            status: None,
            role_count: None,
            resource_count: None,
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                USER_PASSWORD_RESET_EVENT,
                "IAM user password reset",
                &user.id,
                &audit_detail,
            )
            .await?;
        self.credential_commit()
            .commit_password(transaction, &user.id, prepared)
            .await?;

        Ok(ResetPasswordResultView {
            username: user.username,
            password: generated.then_some(plain_password),
        })
    }

    /// Deletes one non-bootstrap user and all dependent rows atomically.
    pub async fn delete_user(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        user_id: &str,
        op_token: &str,
    ) -> Result<IamMutationResultView, AppError> {
        let user_id = normalize_identifier(user_id, "user id", MAX_USER_ID_BYTES)?;
        let op_token = normalize_required_single_line(op_token, "op token", 512)?;
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::USAGE_USER_DELETE,
            )
            .await?;

        let mut transaction = self.state.data_access.database().identity_write().await?;
        let user = self
            .repository
            .find_department_user_target(
                &mut transaction,
                &user_id,
                "DELETE:/api/v1/usage/users/{id}",
            )
            .await?
            .ok_or_else(|| AppError::NotFound("user does not exist".to_string()))?;
        if user.is_bootstrap_admin() {
            return Err(AppError::Forbidden(
                "bootstrap administrator cannot be deleted".to_string(),
            ));
        }
        self.repository
            .delete_user(&mut transaction, &user.id)
            .await?;
        let audit_detail = UserMutationAuditDetail {
            action: "deleted",
            user_id: &user.id,
            target_username: &user.username,
            group_id: None,
            status: None,
            role_count: None,
            resource_count: None,
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                USER_DELETED_EVENT,
                "IAM user deleted",
                &user.id,
                &audit_detail,
            )
            .await?;
        self.credential_commit()
            .commit_revokes(
                transaction,
                vec![CredentialRevoke {
                    principal_id: user.id,
                    current_version: user.authz_version,
                }],
            )
            .await?;
        Ok(IamMutationResultView {
            message: "success".to_string(),
        })
    }

    /// Deletes multiple non-bootstrap users atomically. Bootstrap administrators and unknown ids
    /// are rejected so the whole batch either applies or rolls back.
    pub async fn batch_delete_users(
        &self,
        headers: &HeaderMap,
        principal: &AuthorizedPrincipal,
        request: UserBatchDeleteRequest,
    ) -> Result<BatchDeleteResultView, AppError> {
        let op_token = normalize_required_single_line(&request.op_token, "op token", 512)?;
        if request.ids.is_empty() || request.ids.len() > MAX_BATCH_DELETE_IDS {
            return Err(AppError::BadRequest(
                "batch delete id count is out of range".to_string(),
            ));
        }
        // Normalize and de-duplicate ids up front.
        let mut seen = HashSet::new();
        let mut user_ids = Vec::new();
        for id in &request.ids {
            let normalized = normalize_identifier(id, "user id", MAX_USER_ID_BYTES)?;
            if seen.insert(normalized.clone()) {
                user_ids.push(normalized);
            }
        }
        AuthService::new(self.state.clone())
            .consume_op_token(
                headers,
                &op_token,
                crate::security::op_token_scope::USAGE_USER_BATCH_DELETE,
            )
            .await?;

        let mut transaction = self.state.data_access.database().identity_write().await?;
        user_ids.sort_unstable();
        let mut credentials = Vec::with_capacity(user_ids.len());
        for user_id in &user_ids {
            let user = self
                .repository
                .find_user_for_update(&mut transaction, user_id)
                .await?
                .ok_or_else(|| AppError::NotFound("user does not exist".to_string()))?;
            if user.is_bootstrap_admin() {
                return Err(AppError::Forbidden(
                    "bootstrap administrator cannot be deleted".to_string(),
                ));
            }
            credentials.push(CredentialRevoke {
                principal_id: user.id.clone(),
                current_version: user.authz_version,
            });
            self.repository
                .delete_user(&mut transaction, &user.id)
                .await?;
        }
        let audit_detail = UserBatchDeleteAuditDetail {
            action: "batch_deleted",
            requested_count: request.ids.len(),
            deleted_count: user_ids.len(),
        };
        AuditService::new(self.state.clone())
            .record_iam_mutation_in_transaction(
                &mut transaction,
                principal,
                USER_BATCH_DELETED_EVENT,
                "IAM users batch deleted",
                &principal.user_id,
                &audit_detail,
            )
            .await?;
        self.credential_commit()
            .commit_revokes(transaction, credentials)
            .await?;
        let deleted = i64::try_from(user_ids.len()).map_err(AppError::internal_from)?;
        Ok(BatchDeleteResultView {
            deleted,
            message: "success".to_string(),
        })
    }
}
