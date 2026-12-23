use crate::domain::alerts::{AlertEventView, AlertRecordPageView, AlertRecordQueryParams};
use crate::error::AppError;
use crate::repository::alerts::{AlertFilter, AlertRepository};
use crate::state::AppState;

const MAX_ALERT_PAGE_SIZE: i64 = 200;
const MAX_LIVE_BOOTSTRAP_LIMIT: i64 = 500;
const MAX_FILTER_BYTES: usize = 128;

/// Normalizes an optional alert query filter: trims, rejects overlong/control/markup input, and
/// collapses blank to None so it does not constrain the query. Mirrors the audit filter contract.
fn normalize_alert_filter(value: Option<&str>) -> Result<Option<String>, AppError> {
    match value {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(
            crate::security::input::normalize_required_single_line(
                raw,
                "alert filter",
                MAX_FILTER_BYTES,
            )?,
        )),
        _ => Ok(None),
    }
}

#[derive(Clone)]
pub struct AlertService {
    repository: AlertRepository,
}

impl AlertService {
    pub fn new(state: AppState) -> Self {
        let repository = AlertRepository::new(state.data_access.database().clone());
        Self { repository }
    }

    /// Returns one validated, clamped page of alert records for the admin panel.
    ///
    /// Clamps `page` to >= 1 and `page_size` to `[1, MAX_ALERT_PAGE_SIZE]`, normalizes filter
    /// strings, and rejects an inverted time range. Read-only; no side effects.
    pub async fn list_records(
        &self,
        params: &AlertRecordQueryParams<'_>,
    ) -> Result<AlertRecordPageView, AppError> {
        let page = params.page.unwrap_or(1).max(1);
        let page_size = params.page_size.unwrap_or(50).clamp(1, MAX_ALERT_PAGE_SIZE);
        if let (Some(start), Some(end)) = (params.start_time, params.end_time)
            && start > end
        {
            return Err(AppError::BadRequest(
                "start time must not be after end time".to_string(),
            ));
        }

        let filter = AlertFilter {
            level: normalize_alert_filter(params.level)?,
            event_type: normalize_alert_filter(params.event_type)?,
            keyword: normalize_alert_filter(params.keyword)?,
            start_time: params.start_time,
            end_time: params.end_time,
        };
        let offset = (page - 1).saturating_mul(page_size);
        let (records, total) = self
            .repository
            .list_events(&filter, page_size, offset)
            .await?;
        Ok(AlertRecordPageView {
            list: records.into_iter().map(Into::into).collect(),
            total,
            page,
            page_size,
        })
    }

    /// Returns the newest alerts for the live-notification bootstrap. `limit` is clamped to
    /// `[1, MAX_LIVE_BOOTSTRAP_LIMIT]`. Read-only.
    pub async fn live_bootstrap(
        &self,
        limit: Option<i64>,
    ) -> Result<Vec<AlertEventView>, AppError> {
        let limit = limit.unwrap_or(100).clamp(1, MAX_LIVE_BOOTSTRAP_LIMIT);
        let records = self.repository.recent(limit).await?;
        Ok(records.into_iter().map(Into::into).collect())
    }

    /// Returns one alert by id. Read-only; 404 when the alert does not exist.
    pub async fn detail(&self, id: &str) -> Result<AlertEventView, AppError> {
        let record = self
            .repository
            .find_by_id(id)
            .await?
            .ok_or(AppError::NotFound("alert not found".to_string()))?;
        Ok(record.into())
    }
}
