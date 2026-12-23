use crate::domain::auth::CaptchaRecord;
use crate::error::AppError;
use crate::infrastructure::database::DatabaseStore;

#[derive(Clone)]
pub struct AuthRepository {
    database: DatabaseStore,
}

impl AuthRepository {
    pub fn new(database: DatabaseStore) -> Self {
        Self { database }
    }

    pub async fn create_captcha(
        &self,
        captcha_id: &str,
        code_hash: &str,
        now_epoch_millis: i64,
        expires_at: i64,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_captcha($1, $2, $3, $4)")
            .bind(captcha_id)
            .bind(code_hash)
            .bind(now_epoch_millis)
            .bind(expires_at)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }

    pub async fn consume_captcha(
        &self,
        captcha_id: &str,
    ) -> Result<Option<CaptchaRecord>, AppError> {
        Ok(
            sqlx::query_as::<_, CaptchaRecord>("SELECT * FROM api.consume_captcha($1)")
                .bind(captcha_id)
                .fetch_optional(self.database.pool())
                .await?,
        )
    }

    pub async fn delete_expired_captchas(&self, now_epoch_millis: i64) -> Result<(), AppError> {
        sqlx::query("SELECT api.delete_expired_captchas($1)")
            .bind(now_epoch_millis)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }

    pub async fn create_op_token(
        &self,
        token_id: &str,
        main_session_id: &str,
        token_hash: &str,
        expires_at: i64,
        scope: &str,
        auth_mode: &str,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_op_token($1, $2, $3, $4, $5, $6)")
            .bind(token_id)
            .bind(main_session_id)
            .bind(token_hash)
            .bind(expires_at)
            .bind(scope)
            .bind(auth_mode)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }

    pub async fn consume_op_token(
        &self,
        main_session_id: &str,
        token_hash: &str,
        scope: &str,
        now_epoch_millis: i64,
    ) -> Result<bool, AppError> {
        let consumed = sqlx::query_scalar::<_, bool>("SELECT api.consume_op_token($1, $2, $3, $4)")
            .bind(main_session_id)
            .bind(token_hash)
            .bind(scope)
            .bind(now_epoch_millis)
            .fetch_one(self.database.pool())
            .await?;
        Ok(consumed)
    }

    pub async fn delete_expired_op_tokens(&self, now_epoch_millis: i64) -> Result<(), AppError> {
        sqlx::query("SELECT api.delete_expired_op_tokens($1)")
            .bind(now_epoch_millis)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }
}
