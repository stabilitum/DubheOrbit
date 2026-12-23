use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use thiserror::Error;

use crate::response::ApiResponse;
use crate::security::SecurityError;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("database error: {0}")]
    Database(String),
    #[error("database error: {message}")]
    DatabaseContext {
        message: String,
        sqlstate: Option<String>,
        constraint: Option<String>,
        table: Option<String>,
    },
    #[error("cache error: {0}")]
    Cache(String),
    #[error("当前会话已锁定")]
    ScreenLocked,
    #[error("request is not authorized")]
    Unauthorized,
    #[error("service unavailable")]
    ServiceUnavailable,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("too many requests; retry after {0} seconds")]
    TooManyRequests(u64),
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
    #[error("internal server error")]
    Internal,
}

impl AppError {
    /// 记录被吞掉的原始错误后返回统一内部错误；对外响应仍不泄露实现细节。
    ///
    /// 用于请求路径把底层错误收敛为统一内部错误：原始错误只进结构化日志，
    /// 客户端只看到 "internal server error"。
    pub fn internal_from(error: impl std::fmt::Display) -> Self {
        tracing::error!(error = %error, "request failed with internal error");
        AppError::Internal
    }

    fn status(&self) -> StatusCode {
        match self {
            AppError::Config(_)
            | AppError::Database(_)
            | AppError::DatabaseContext { .. }
            | AppError::Cache(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AppError::BadRequest(_) => StatusCode::BAD_REQUEST,
            AppError::NotFound(_) => StatusCode::NOT_FOUND,
            AppError::Conflict(_) => StatusCode::CONFLICT,
            AppError::ScreenLocked => StatusCode::LOCKED,
            AppError::Unauthorized => StatusCode::UNAUTHORIZED,
            AppError::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            AppError::Forbidden(_) => StatusCode::FORBIDDEN,
            AppError::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            AppError::NotImplemented(_) => StatusCode::NOT_IMPLEMENTED,
            AppError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn public_message(&self) -> String {
        match self {
            AppError::Config(_)
            | AppError::Database(_)
            | AppError::DatabaseContext { .. }
            | AppError::Cache(_)
            | AppError::Internal
            | AppError::ServiceUnavailable => "internal server error".to_string(),
            // NotImplemented 携带的是内部实现进度描述（如 "IAM write persistence is pending"），
            // 不得回显给客户端；对外统一返回泛化文案，细节仅通过 internal_kind 记入日志。
            AppError::NotImplemented(_) => "not implemented".to_string(),
            _ => self.to_string(),
        }
    }

    fn internal_kind(&self) -> Option<&'static str> {
        match self {
            AppError::Config(_) => Some("configuration"),
            AppError::Database(_) | AppError::DatabaseContext { .. } => Some("database"),
            AppError::Cache(_) => Some("cache"),
            AppError::Internal => Some("internal"),
            AppError::ServiceUnavailable => Some("service_unavailable"),
            AppError::NotImplemented(_) => Some("not_implemented"),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for AppError {
    fn from(error: sqlx::Error) -> Self {
        let sqlx::Error::Database(database_error) = &error else {
            return AppError::Database(error.to_string());
        };
        let sqlstate = database_error.code().map(|code| code.to_string());
        match sqlstate.as_deref() {
            Some("22023") | Some("23514") => {
                AppError::BadRequest("invalid request payload".to_string())
            }
            Some("23505") => AppError::Conflict("resource already exists".to_string()),
            Some("23503") => AppError::Conflict("resource is still referenced".to_string()),
            _ => AppError::DatabaseContext {
                message: error.to_string(),
                sqlstate,
                constraint: database_error.constraint().map(str::to_string),
                table: database_error.table().map(str::to_string),
            },
        }
    }
}

impl From<SecurityError> for AppError {
    fn from(error: SecurityError) -> Self {
        match error {
            SecurityError::Config(message) => AppError::Config(message.to_string()),
            SecurityError::Crypto | SecurityError::InvalidEncodedValue => AppError::Internal,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = self.status();
        if let Some(error_kind) = self.internal_kind() {
            match &self {
                AppError::DatabaseContext {
                    sqlstate,
                    constraint,
                    table,
                    ..
                } => {
                    tracing::error!(
                        error_kind,
                        status = status.as_u16(),
                        sqlstate = sqlstate.as_deref().unwrap_or("unknown"),
                        constraint = constraint.as_deref().unwrap_or("unknown"),
                        table = table.as_deref().unwrap_or("unknown"),
                        "request failed internally"
                    );
                }
                AppError::Database(_) => {
                    tracing::error!(
                        error_kind,
                        status = status.as_u16(),
                        sqlstate = "unknown",
                        constraint = "unknown",
                        table = "unknown",
                        "request failed internally"
                    );
                }
                _ => {
                    tracing::error!(
                        error_kind,
                        status = status.as_u16(),
                        "request failed internally"
                    );
                }
            }
        }
        let message = self.public_message();
        let body = ApiResponse::<()>::error(status.as_u16(), message);
        (status, axum::Json(body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependency_failure_has_service_unavailable_status() {
        assert_eq!(
            AppError::ServiceUnavailable.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            AppError::ServiceUnavailable.public_message(),
            "internal server error"
        );
    }

    #[test]
    fn infrastructure_errors_do_not_expose_internal_details() {
        let database = AppError::Database("secret database detail".to_string());
        let cache = AppError::Cache("secret cache detail".to_string());

        assert_eq!(database.public_message(), "internal server error");
        assert_eq!(cache.public_message(), "internal server error");
        assert_eq!(database.internal_kind(), Some("database"));
        assert_eq!(cache.internal_kind(), Some("cache"));
        let detailed = AppError::DatabaseContext {
            message: "violates secret_constraint".to_string(),
            sqlstate: Some("23505".to_string()),
            constraint: Some("secret_constraint".to_string()),
            table: Some("secret_table".to_string()),
        };
        assert_eq!(detailed.public_message(), "internal server error");
        assert_eq!(detailed.internal_kind(), Some("database"));
    }

    #[test]
    fn bad_request_keeps_safe_validation_message() {
        let error = AppError::BadRequest("invalid identifier".to_string());

        assert_eq!(error.public_message(), "bad request: invalid identifier");
    }

    #[test]
    fn not_implemented_hides_internal_progress_detail() {
        let error = AppError::NotImplemented("IAM write persistence is pending");

        assert_eq!(error.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(error.public_message(), "not implemented");
        assert_eq!(error.internal_kind(), Some("not_implemented"));
    }

    #[test]
    fn domain_errors_keep_safe_public_messages() {
        let not_found = AppError::NotFound("role does not exist".to_string());
        let conflict = AppError::Conflict("role code already exists".to_string());

        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        assert_eq!(not_found.public_message(), "not found: role does not exist");
        assert_eq!(
            conflict.public_message(),
            "conflict: role code already exists"
        );
    }
}
