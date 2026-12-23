use super::*;

impl IamService {
    pub(crate) async fn update_role_features(
        &self,
        role_id: &str,
        revision: i64,
        features: &[String],
    ) -> Result<bool, AppError> {
        let id = validate_id(role_id, "role id")?;
        let keys = normalize_catalog_codes(
            features,
            "feature codes",
            MAX_CATALOG_SELECTIONS,
            MAX_CATALOG_CODE_BYTES,
        )?;
        let mut tx = self.state.data_access.database().identity_write().await?;
        let (catalog, dependencies, links) = self
            .repository
            .list_role_authorization_catalog_in_transaction(&mut tx)
            .await?;
        let compiled =
            compile_role_authorization(&keys, &[], &[], &catalog, &dependencies, &links)?;
        let changed: bool = sqlx::query_scalar("SELECT api.set_role_features($1,$2,$3)")
            .bind(&id)
            .bind(revision)
            .bind(compiled.feature_codes)
            .fetch_one(&mut *tx)
            .await
            .map_err(
                |error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                    Some("P0002") => AppError::NotFound("角色不存在或不可授权".into()),
                    Some("42501") => AppError::Forbidden("所选功能或其依赖超出可委派范围".into()),
                    Some("AD409") => AppError::Conflict("角色授权已更新，请重新打开属性".into()),
                    Some("22023") => AppError::BadRequest("角色授权参数无效".into()),
                    _ => error.into(),
                },
            )?;
        if !changed {
            tx.commit().await?;
            return Ok(false);
        }
        let affected = self
            .repository
            .advance_role_members(&mut tx, &id, now_epoch_millis())
            .await?;
        self.credential_commit()
            .commit_advances(tx, role_credential_advances(affected))
            .await?;
        Ok(true)
    }
}
