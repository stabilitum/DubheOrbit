use crate::domain::remote::{RemoteRecordingRecord, RemoteSessionRecord};
use crate::error::AppError;
use crate::infrastructure::database::DatabaseStore;

pub struct RemoteSessionWriteValues<'a> {
    pub session_id: &'a str,
    pub main_session_id: &'a str,
    pub user_id: &'a str,
    pub device_id: &'a str,
    pub protocol: &'a str,
    pub state: &'a str,
    pub created_at: i64,
    pub expires_at: i64,
}

pub struct RemoteRecordingWriteValues<'a> {
    pub recording_id: &'a str,
    pub session_id: &'a str,
    pub user_id: &'a str,
    pub device_id: &'a str,
    pub protocol: &'a str,
    pub storage_operation_id: uuid::Uuid,
    pub wrapped_dek: &'a str,
    pub state: &'a str,
    pub created_at: i64,
}

#[derive(sqlx::FromRow)]
pub(crate) struct GuacdMethod {
    pub port: Option<i32>,
    pub credential_id: Option<String>,
    pub embedded_files: bool,
}

#[derive(sqlx::FromRow)]
struct RecordingIdentity {
    recording_id: String,
}

#[derive(Clone)]
pub struct RemoteRepository {
    database: DatabaseStore,
}

impl RemoteRepository {
    /// 返回当前主体获准连接的登记方式；未指定协议时选择排在最前的获准方式。
    pub async fn connect_method(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        device_id: &str,
        protocol: Option<&str>,
    ) -> Result<Option<(String, Option<i32>)>, AppError> {
        Ok(sqlx::query_as("SELECT protocol,port FROM data.remote_connect_methods WHERE id=$1 AND ($2::text IS NULL OR protocol=$2) ORDER BY position,protocol LIMIT 1")
            .bind(device_id).bind(protocol).fetch_optional(&mut **tx).await?)
    }

    /// 兑换正式隧道时按当前身份、设备和协议读取登记端口与凭据；无授权时不返回行。
    pub(crate) async fn guacd_method(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        device_id: &str,
        protocol: &str,
    ) -> Result<Option<GuacdMethod>, AppError> {
        Ok(sqlx::query_as(include_str!("remote-guacd-method.sql"))
            .bind(device_id)
            .bind(protocol)
            .fetch_optional(&mut **tx)
            .await?)
    }

    pub async fn allows_file_access(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        device_id: &str,
        protocol: &str,
    ) -> Result<bool, AppError> {
        Ok(sqlx::query_scalar(include_str!("remote-file-access.sql"))
            .bind(device_id)
            .bind(protocol)
            .fetch_one(&mut **tx)
            .await?)
    }

    pub async fn recording_operation(&self, recording_id: &str) -> Result<uuid::Uuid, AppError> {
        self.database.in_context(async |conn| {
        sqlx::query_scalar(
            "SELECT storage_operation_id FROM remote_recordings WHERE recording_id=$1 AND user_id=nullif(current_setting('adms.actor_id',true),'')",
        )
        .bind(recording_id).fetch_one(conn).await.map_err(AppError::from)
    }).await
    }

    pub fn new(database: DatabaseStore) -> Self {
        Self { database }
    }

    pub async fn create_session(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        values: &RemoteSessionWriteValues<'_>,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT api.create_remote_session($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(values.session_id)
            .bind(values.main_session_id)
            .bind(values.user_id)
            .bind(values.device_id)
            .bind(values.protocol)
            .bind(values.state)
            .bind(values.created_at)
            .bind(values.expires_at)
            .execute(&mut **transaction)
            .await
            .map_err(|error| match error.as_database_error() {
                Some(db)
                    if db.code().as_deref() == Some("42501")
                        && db.message() == "remote_session_not_authorized" =>
                {
                    AppError::NotFound("远程设备不可用".into())
                }
                _ => AppError::from(error),
            })?;
        Ok(())
    }

    /// HTTP 会话操作按原登录和当前资源授权重新选取记录；后台收尾不使用此入口。
    pub async fn find_authorized_session(
        &self,
        session_id: &str,
        main_session_id: &str,
    ) -> Result<Option<RemoteSessionRecord>, AppError> {
        let mut tx = self.database.begin().await?;
        let record = sqlx::query_as(include_str!("remote-http-session.sql"))
            .bind(session_id)
            .bind(main_session_id)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(record)
    }

    pub async fn find_session(
        &self,
        session_id: &str,
    ) -> Result<Option<RemoteSessionRecord>, AppError> {
        let mut tx = self.database.begin().await?;
        let session = sqlx::query_as::<_, RemoteSessionRecord>(
            r#"
SELECT session_id, main_session_id, user_id, device_id, protocol, state, created_at, expires_at,
       connected_at, activated_at, closed_at, close_reason
FROM remote_sessions
WHERE session_id = $1 AND tenant_id=data.session_tenant()
  AND user_id=nullif(current_setting('adms.actor_id',true),'')
"#,
        )
        .bind(session_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(session)
    }

    /// Transitions a session to a new state, stamping the matching timestamp column. Only the
    /// caller-provided `now` is written to the column named by `timestamp_column` (validated by
    /// the service against a fixed set), keeping the query parameterized.
    pub async fn update_session_state(
        &self,
        session_id: &str,
        state: &str,
        connected_at: Option<i64>,
        activated_at: Option<i64>,
        closed_at: Option<i64>,
        close_reason: Option<&str>,
    ) -> Result<(), AppError> {
        let mut tx = self.database.begin().await?;
        let updated = sqlx::query_scalar::<_, bool>(
            "SELECT api.update_remote_session_state($1, $2, $3, $4, $5, $6)",
        )
        .bind(session_id)
        .bind(state)
        .bind(connected_at)
        .bind(activated_at)
        .bind(closed_at)
        .bind(close_reason)
        .fetch_one(&mut *tx)
        .await?;
        if !updated {
            return Err(AppError::NotFound(
                "remote session does not exist".to_string(),
            ));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn create_recording(
        &self,
        values: &RemoteRecordingWriteValues<'_>,
    ) -> Result<(), AppError> {
        self.database
            .in_context(async |conn| {
                sqlx::query(
                    "SELECT api.create_remote_recording($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                )
                .bind(values.recording_id)
                .bind(values.session_id)
                .bind(values.user_id)
                .bind(values.device_id)
                .bind(values.protocol)
                .bind(values.storage_operation_id)
                .bind(values.wrapped_dek)
                .bind(values.state)
                .bind(values.created_at)
                .execute(conn)
                .await
                .map_err(AppError::from)
            })
            .await?;
        Ok(())
    }

    pub async fn find_recording_by_session(
        &self,
        session_id: &str,
    ) -> Result<Option<String>, AppError> {
        let row = self
            .database
            .in_context(async |conn| {
                sqlx::query_as::<_, RecordingIdentity>(
                    r#"
SELECT recording_id
FROM remote_recordings
WHERE session_id = $1 AND user_id=nullif(current_setting('adms.actor_id',true),'')
"#,
                )
                .bind(session_id)
                .fetch_optional(conn)
                .await
                .map_err(AppError::from)
            })
            .await?;
        Ok(row.map(|value| value.recording_id))
    }

    pub async fn update_recording_state(
        &self,
        recording_id: &str,
        state: &str,
        started_at: Option<i64>,
        finished_at: Option<i64>,
        failure_reason: Option<&str>,
    ) -> Result<(), AppError> {
        let updated = self
            .database
            .in_context(async |conn| {
                sqlx::query_scalar::<_, bool>(
                    "SELECT api.update_remote_recording_state($1, $2, $3, $4, $5)",
                )
                .bind(recording_id)
                .bind(state)
                .bind(started_at)
                .bind(finished_at)
                .bind(failure_reason)
                .fetch_one(conn)
                .await
                .map_err(AppError::from)
            })
            .await?;
        if !updated {
            return Err(AppError::NotFound(
                "remote recording does not exist".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn list_recordings_for_user(
        &self,
        user_id: &str,
        limit: i64,
        offset: i64,
        keyword: &str,
        started_after: Option<i64>,
        started_before: Option<i64>,
    ) -> Result<(i64, Vec<RemoteRecordingRecord>), AppError> {
        self.database
            .in_context(async |conn| {
                let (total, json): (i64, String) =
                    sqlx::query_as(include_str!("recording-page.sql"))
                        .bind(user_id)
                        .bind(limit)
                        .bind(keyword)
                        .bind(started_after)
                        .bind(started_before)
                        .bind(offset)
                        .fetch_one(conn)
                        .await?;
                Ok((
                    total,
                    serde_json::from_str(&json).map_err(AppError::internal_from)?,
                ))
            })
            .await
    }

    pub async fn find_recording_for_user(
        &self,
        recording_id: &str,
        user_id: &str,
    ) -> Result<Option<RemoteRecordingRecord>, AppError> {
        self.database.in_context(async |conn| {
        sqlx::query_as::<_, RemoteRecordingRecord>(
            r#"
SELECT r.recording_id, r.session_id, r.device_id, r.protocol, r.state, r.created_at, r.started_at, r.finished_at, r.failure_reason,
       COALESCE(u.username, r.user_id) AS username, COALESCE(d.name, r.device_id) AS device_name,
       COALESCE(d.address, d.ip, '') AS device_address
FROM data.actor_recordings r
LEFT JOIN iam_users u ON (u.tenant_id,u.id)=(r.tenant_id,r.user_id)
LEFT JOIN devices d ON (d.tenant_id,d.id)=(r.tenant_id,r.device_id)
WHERE r.recording_id = $1 AND r.user_id = $2
"#,
        )
        .bind(recording_id)
        .bind(user_id).fetch_optional(conn).await.map_err(AppError::from)
    }).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_playback_token(
        &self,
        token_id: &str,
        token_hash: &str,
        main_session_id: &str,
        user_id: &str,
        recording_id: &str,
        expires_at: i64,
        created_at: i64,
    ) -> Result<(), AppError> {
        self.database
            .in_context(async |conn| {
                sqlx::query(
                    "SELECT api.create_recording_playback_token($1, $2, $3, $4, $5, $6, $7)",
                )
                .bind(token_id)
                .bind(token_hash)
                .bind(main_session_id)
                .bind(user_id)
                .bind(recording_id)
                .bind(expires_at)
                .bind(created_at)
                .execute(conn)
                .await
                .map_err(AppError::from)
            })
            .await?;
        Ok(())
    }

    pub async fn delete_expired_playback_tokens(&self, now: i64) -> Result<(), AppError> {
        sqlx::query("SELECT api.delete_expired_recording_playback_tokens($1)")
            .bind(now)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }

    /// Purges terminal, expired session rows. Consumed by the periodic cleanup sweep.
    pub async fn delete_expired_sessions(&self, now_epoch_millis: i64) -> Result<(), AppError> {
        sqlx::query("SELECT api.delete_expired_remote_sessions($1)")
            .bind(now_epoch_millis)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }
}
