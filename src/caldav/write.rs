//! Opt-in CalDAV write operations (`create_event`, `delete_event`).

use std::fmt::Write as _;

use chrono::{DateTime, Datelike, NaiveDate, Utc};
use uuid::Uuid;

use crate::caldav::{list_calendars, parse_query_datetime};
use crate::error::{FolioError, Result};
use crate::mail::write::validate_email_address;
use crate::model::{CalendarEvent, HttpEndpoint};
use crate::webdav::{
    append_path_segments, apply_auth, build_http_client, read_http_error, resolve_href,
};

/// Input payload for creating a new calendar event.
#[derive(Debug, Clone)]
pub struct NewCalendarEvent {
    /// Optional target calendar ID (defaults to primary `VEVENT` calendar).
    pub calendar_id: Option<String>,
    /// Event title (`SUMMARY`).
    pub summary: String,
    /// Start timestamp (RFC 3339 or `YYYY-MM-DD`).
    pub start: String,
    /// Optional end timestamp (RFC 3339 or `YYYY-MM-DD`; defaults to +1 hour or +1 day).
    pub end: Option<String>,
    /// Optional location.
    pub location: Option<String>,
    /// Optional description.
    pub description: Option<String>,
    /// Optional attendee email addresses.
    pub attendees: Vec<String>,
}

/// Creates a new `VEVENT` on a CalDAV calendar via HTTP `PUT` with `If-None-Match: *`.
pub async fn create_event(
    endpoint: &HttpEndpoint,
    input: &NewCalendarEvent,
) -> Result<CalendarEvent> {
    let summary = input.summary.trim();
    if summary.is_empty() {
        return Err(FolioError::InvalidArgument(
            "event summary must not be empty".into(),
        ));
    }

    let target_cal = resolve_target_calendar(endpoint, input.calendar_id.as_deref()).await?;
    let uid = format!("{}@folio-mcp", Uuid::new_v4());
    let (ics_body, event) = build_vevent_ics(&uid, &target_cal, input)?;

    let filename = format!("{uid}.ics");
    let event_url = append_path_segments(&target_cal, &[&filename])?;
    let client = build_http_client()?;
    let resp = apply_auth(client.put(&event_url), &endpoint.auth)
        .header("Content-Type", "text/calendar; charset=utf-8")
        .header("If-None-Match", "*")
        .body(ics_body)
        .send()
        .await
        .map_err(|err| FolioError::Protocol(format!("CalDAV PUT event failed: {err}")))?;

    if !resp.status().is_success() {
        return Err(read_http_error("CalDAV PUT event", &endpoint.auth, resp).await);
    }

    Ok(event)
}

/// Deletes an event from a CalDAV calendar by `UID` (validates UID against path traversal).
pub async fn delete_event(
    endpoint: &HttpEndpoint,
    calendar_id: Option<&str>,
    uid: &str,
) -> Result<String> {
    let safe_uid = validate_resource_uid(uid)?;
    let target_cal = resolve_target_calendar(endpoint, calendar_id).await?;
    let filename = format!("{safe_uid}.ics");
    let event_url = append_path_segments(&target_cal, &[&filename])?;

    let client = build_http_client()?;
    let resp = apply_auth(client.delete(&event_url), &endpoint.auth)
        .send()
        .await
        .map_err(|err| FolioError::Protocol(format!("CalDAV DELETE event failed: {err}")))?;

    let status = resp.status();
    if !status.is_success() && status.as_u16() != 204 {
        return Err(read_http_error("CalDAV DELETE event", &endpoint.auth, resp).await);
    }

    Ok(safe_uid)
}

/// Builds a strictly escaped RFC 5545 `VCALENDAR`/`VEVENT` payload and its [`CalendarEvent`].
pub fn build_vevent_ics(
    uid: &str,
    calendar_id: &str,
    input: &NewCalendarEvent,
) -> Result<(String, CalendarEvent)> {
    let safe_uid = validate_resource_uid(uid)?;
    let summary = input.summary.trim();
    if summary.is_empty() {
        return Err(FolioError::InvalidArgument(
            "event summary must not be empty".into(),
        ));
    }

    let (dtstart_line, dtend_line, start_iso, end_iso, all_day) =
        format_event_window(&input.start, input.end.as_deref())?;

    let attendees: Vec<String> = input
        .attendees
        .iter()
        .map(|a| validate_email_address(a))
        .collect::<Result<_>>()?;

    let dtstamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let mut ics = String::with_capacity(512);
    ics.push_str("BEGIN:VCALENDAR\r\n");
    ics.push_str("VERSION:2.0\r\n");
    ics.push_str("PRODID:-//folio-mcp//CalDAV Client//EN\r\n");
    ics.push_str("BEGIN:VEVENT\r\n");
    let _ = write!(ics, "UID:{safe_uid}\r\n");
    let _ = write!(ics, "DTSTAMP:{dtstamp}\r\n");
    let _ = write!(ics, "{dtstart_line}\r\n");
    let _ = write!(ics, "{dtend_line}\r\n");
    let _ = write!(ics, "SUMMARY:{}\r\n", escape_ical_text(summary));
    if let Some(loc) = input
        .location
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(ics, "LOCATION:{}\r\n", escape_ical_text(loc));
    }
    if let Some(desc) = input
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(ics, "DESCRIPTION:{}\r\n", escape_ical_text(desc));
    }
    for addr in &attendees {
        let _ = write!(ics, "ATTENDEE:mailto:{addr}\r\n");
    }
    ics.push_str("END:VEVENT\r\n");
    ics.push_str("END:VCALENDAR\r\n");

    let event = CalendarEvent {
        uid: safe_uid,
        calendar_id: calendar_id.to_string(),
        summary: summary.to_string(),
        start: Some(start_iso),
        end: Some(end_iso),
        all_day,
        location: input.location.clone().filter(|s| !s.trim().is_empty()),
        description: input.description.clone().filter(|s| !s.trim().is_empty()),
        organizer: None,
        attendees,
        status: Some("CONFIRMED".to_string()),
        recurrence_rule: None,
        recurrence_id: None,
    };

    Ok((ics, event))
}

async fn resolve_target_calendar(
    endpoint: &HttpEndpoint,
    calendar_id: Option<&str>,
) -> Result<String> {
    let explicit = calendar_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|id| {
            let resolved = resolve_href(&endpoint.base_url, id)?;
            let parsed = url::Url::parse(&resolved).map_err(|err| {
                FolioError::InvalidArgument(format!("invalid calendar_id URL: {err}"))
            })?;
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(FolioError::InvalidArgument(
                    "calendar_id must not contain query or fragment components".into(),
                ));
            }
            Ok(resolved)
        })
        .transpose()?;

    let calendars: Vec<_> = list_calendars(endpoint)
        .await?
        .into_iter()
        .filter(|c| {
            c.components.is_empty()
                || c.components
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case("VEVENT"))
        })
        .collect();

    if let Some(candidate) = explicit {
        let normalized = candidate.trim_end_matches('/');
        return calendars
            .into_iter()
            .find(|c| c.id.trim_end_matches('/') == normalized)
            .map(|c| c.id)
            .ok_or_else(|| {
                FolioError::InvalidArgument(
                    "calendar_id does not match any discovered VEVENT calendar on this account"
                        .into(),
                )
            });
    }

    calendars
        .into_iter()
        .next()
        .map(|c| c.id)
        .ok_or_else(|| FolioError::Protocol("no writable calendar discovered on endpoint".into()))
}

fn format_event_window(
    start_raw: &str,
    end_raw: Option<&str>,
) -> Result<(String, String, String, String, bool)> {
    let trimmed = start_raw.trim();
    if let Ok(start_date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        validate_ical_year(start_date.year(), "event start date")?;
        let end_date = if let Some(e) = end_raw.map(str::trim).filter(|s| !s.is_empty()) {
            let parsed = NaiveDate::parse_from_str(e, "%Y-%m-%d").map_err(|_| {
                FolioError::InvalidArgument(format!("all-day event end '{e}' must be YYYY-MM-DD"))
            })?;
            validate_ical_year(parsed.year(), "event end date")?;
            parsed
        } else {
            let next = start_date
                .checked_add_signed(chrono::Duration::days(1))
                .ok_or_else(|| {
                    FolioError::InvalidArgument("event start date is out of supported range".into())
                })?;
            validate_ical_year(next.year(), "event end date")?;
            next
        };
        if end_date < start_date {
            return Err(FolioError::InvalidArgument(
                "event end date must not precede start date".into(),
            ));
        }
        return Ok((
            format!("DTSTART;VALUE=DATE:{}", start_date.format("%Y%m%d")),
            format!("DTEND;VALUE=DATE:{}", end_date.format("%Y%m%d")),
            start_date.format("%Y-%m-%d").to_string(),
            end_date.format("%Y-%m-%d").to_string(),
            true,
        ));
    }

    let start_dt: DateTime<Utc> = parse_query_datetime(Some(trimmed), Utc::now())?;
    let default_end = start_dt
        .checked_add_signed(chrono::Duration::hours(1))
        .ok_or_else(|| {
            FolioError::InvalidArgument("event start time is out of supported range".into())
        })?;
    let end_dt: DateTime<Utc> = parse_query_datetime(end_raw, default_end)?;
    validate_ical_year(end_dt.year(), "event end time")?;
    if end_dt < start_dt {
        return Err(FolioError::InvalidArgument(
            "event end time must not precede start time".into(),
        ));
    }
    Ok((
        format!("DTSTART:{}", start_dt.format("%Y%m%dT%H%M%SZ")),
        format!("DTEND:{}", end_dt.format("%Y%m%dT%H%M%SZ")),
        start_dt.to_rfc3339(),
        end_dt.to_rfc3339(),
        false,
    ))
}

fn validate_ical_year(year: i32, label: &str) -> Result<()> {
    if (1..=9999).contains(&year) {
        Ok(())
    } else {
        Err(FolioError::InvalidArgument(format!(
            "{label} year {year} is outside RFC 5545 supported range (0001..=9999)"
        )))
    }
}

/// Validates a CalDAV/CardDAV UID so it cannot traverse URL paths or inject iCal/vCard lines.
pub fn validate_resource_uid(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed == "."
        || trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | ' ' | '\t'))
    {
        return Err(FolioError::InvalidArgument(format!(
            "invalid resource UID: '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Escapes text values per RFC 5545 section 3.3.11 (eliminating raw CR/LF injection).
#[must_use]
pub fn escape_ical_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' => {}
            '\n' => out.push_str("\\n"),
            '\\' => out.push_str("\\\\"),
            ',' => out.push_str("\\,"),
            ';' => out.push_str("\\;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_escaped_all_day_and_timed_vevent() {
        let input = NewCalendarEvent {
            calendar_id: None,
            summary: "Launch, v0.2; Review".into(),
            start: "2026-12-10T15:00:00Z".into(),
            end: Some("2026-12-10T16:00:00Z".into()),
            location: Some("Room A".into()),
            description: Some("Line 1\nLine 2".into()),
            attendees: vec!["alice@example.com".into()],
        };
        let (ics, ev) = build_vevent_ics("evt-1@folio-mcp", "cal", &input).expect("build ics");
        assert!(ics.contains("SUMMARY:Launch\\, v0.2\\; Review\r\n"));
        assert!(ics.contains("DESCRIPTION:Line 1\\nLine 2\r\n"));
        assert!(ics.contains("ATTENDEE:mailto:alice@example.com\r\n"));
        assert!(!ev.all_day);
    }

    #[test]
    fn rejects_path_traversal_uid() {
        assert!(validate_resource_uid(".").is_err());
        assert!(validate_resource_uid("..").is_err());
        assert!(validate_resource_uid("../evil").is_err());
        assert!(validate_resource_uid("a/b").is_err());
        assert!(validate_resource_uid("ok-uid@folio-mcp").is_ok());
    }

    #[test]
    fn rejects_overflow_and_extended_year_event_dates() {
        for bad_start in ["+262142-12-31", "9999-12-31", "0000-01-01"] {
            let input = NewCalendarEvent {
                calendar_id: None,
                summary: "Overflow Test".into(),
                start: bad_start.into(),
                end: None,
                location: None,
                description: None,
                attendees: Vec::new(),
            };
            assert!(
                build_vevent_ics("evt-1@folio-mcp", "cal", &input).is_err(),
                "expected error for start='{bad_start}'"
            );
        }
    }
}
