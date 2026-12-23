use time::OffsetDateTime;

/// Returns the current Unix epoch timestamp in milliseconds.
///
/// Contract:
/// - Time source is UTC system time from `time::OffsetDateTime`.
/// - Saturates to `i64::MAX` if the platform timestamp cannot fit into `i64`.
/// - Complexity: O(1) time and O(1) space.
pub fn now_epoch_millis() -> i64 {
    let nanos = OffsetDateTime::now_utc().unix_timestamp_nanos();
    i64::try_from(nanos / 1_000_000).unwrap_or(i64::MAX)
}
