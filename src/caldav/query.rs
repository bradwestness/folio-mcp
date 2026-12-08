//! CalDAV event query time-window validation and RFC 3339 / `YYYY-MM-DD` parsing.

use chrono::{DateTime, Datelike, Duration, Utc};

use crate::error::{FolioError, Result};

/// Resolves and validates a CalDAV `VEVENT` query window `[start, end)` per RFC 4791 §9.9.
pub(crate) fn resolve_event_query_window(
    start: Option<&str>,
    end: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let start_dt = parse_query_datetime(start, now)?;
    let default_end = start_dt
        .checked_add_signed(Duration::days(7))
        .ok_or_else(|| FolioError::InvalidArgument("event query start is out of range".into()))?;
    let end_dt = parse_query_datetime(end, default_end)?;

    if !(1..=9999).contains(&end_dt.year()) {
        return Err(FolioError::InvalidArgument(
            "event query end year is out of RFC 5545 range (0001..=9999)".into(),
        ));
    }
    if end_dt <= start_dt {
        return Err(FolioError::InvalidArgument(
            "event query end must be strictly after start".into(),
        ));
    }
    Ok((start_dt, end_dt))
}

/// Parses an ISO-8601 RFC 3339 timestamp or `YYYY-MM-DD` date into UTC.
pub fn parse_query_datetime(raw: Option<&str>, default: DateTime<Utc>) -> Result<DateTime<Utc>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        let utc = dt.with_timezone(&Utc);
        if !(1..=9999).contains(&utc.year()) {
            return Err(FolioError::InvalidArgument(format!(
                "date/time year out of RFC 5545 range (0001..=9999): '{s}'"
            )));
        }
        return Ok(utc);
    }
    if let Ok(naive) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
        && let Some(ndt) = naive.and_hms_opt(0, 0, 0)
    {
        if !(1..=9999).contains(&naive.year()) {
            return Err(FolioError::InvalidArgument(format!(
                "date year out of RFC 5545 range (0001..=9999): '{s}'"
            )));
        }
        return Ok(ndt.and_utc());
    }
    Err(FolioError::InvalidArgument(format!(
        "invalid date/time '{s}' (expected RFC 3339 like 2026-12-08T00:00:00Z or YYYY-MM-DD)"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_query_window_rejects_non_increasing_and_five_digit_years() {
        let now = DateTime::parse_from_rfc3339("2026-12-08T00:00:00Z")
            .expect("now")
            .with_timezone(&Utc);
        // Same start and end violates RFC 4791 §9.9.
        assert!(resolve_event_query_window(Some("2026-12-08"), Some("2026-12-08"), now).is_err());
        // Inverted range violates RFC 4791 §9.9.
        assert!(resolve_event_query_window(Some("2026-12-10"), Some("2026-12-08"), now).is_err());
        // Default +7 days rolling past year 9999 must be rejected.
        assert!(resolve_event_query_window(Some("9999-12-28"), None, now).is_err());
        // Valid range passes.
        let (s, e) =
            resolve_event_query_window(Some("2026-12-08"), Some("2026-12-09"), now).expect("valid");
        assert!(e > s);
    }
}
