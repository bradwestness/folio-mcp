//! CalDAV client (`PROPFIND` discovery + `calendar-query` `REPORT` for `VEVENT` & `VTODO`).

pub mod ics;
pub mod write;

use std::collections::HashSet;

use chrono::{DateTime, Datelike, Duration, Utc};

use crate::caldav::ics::{parse_vevents_bounded, parse_vtodos_bounded};
use crate::error::{FolioError, Result};
use crate::model::{CalendarEvent, CalendarSummary, HttpEndpoint, TaskItem};
use crate::sanitize::{sanitize_single_line, sanitize_text};
use crate::webdav::{DavResponse, build_http_client, resolve_href, send_dav_xml};

const MAX_CALENDARS: usize = 64;
const MAX_CALENDAR_COMPONENTS: usize = 16;
const MAX_COLLECTED_CALDAV_ITEMS: usize = 4_096;

const PROPFIND_PRINCIPAL_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop>
    <d:current-user-principal/>
    <c:calendar-home-set/>
    <d:displayname/>
    <d:resourcetype/>
    <c:supported-calendar-component-set/>
  </d:prop>
</d:propfind>"#;

const PROPFIND_HOME_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop>
    <d:displayname/>
    <d:resourcetype/>
    <c:calendar-description/>
    <c:supported-calendar-component-set/>
  </d:prop>
</d:propfind>"#;

/// Lists all calendars discoverable from a CalDAV endpoint.
pub async fn list_calendars(endpoint: &HttpEndpoint) -> Result<Vec<CalendarSummary>> {
    let client = build_http_client()?;
    let initial = send_dav_xml(
        &client,
        endpoint,
        &endpoint.base_url,
        "PROPFIND",
        "0",
        PROPFIND_PRINCIPAL_XML,
    )
    .await?;

    // Case 1: The configured URL itself is already a calendar collection (e.g. Google GOA CalDAV).
    let mut direct = extract_calendars(&endpoint.base_url, &initial);
    if !direct.is_empty() {
        return Ok(direct);
    }

    // Case 2: Discover calendar-home-set directly or via current-user-principal.
    let home_url = discover_calendar_home(&client, endpoint, &initial).await?;
    let home_entries = send_dav_xml(
        &client,
        endpoint,
        &home_url,
        "PROPFIND",
        "1",
        PROPFIND_HOME_XML,
    )
    .await?;

    direct = extract_calendars(&home_url, &home_entries);
    Ok(direct)
}

/// Lists `VEVENT` items within `[start, end]` on the specified calendar (or first discovered calendar).
pub async fn list_events(
    endpoint: &HttpEndpoint,
    calendar_id: Option<&str>,
    start: Option<&str>,
    end: Option<&str>,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<CalendarEvent>> {
    let (start_dt, end_dt) = resolve_event_query_window(start, end, Utc::now())?;
    if limit == 0 {
        return Ok(Vec::new());
    }

    let target_url = match calendar_id {
        Some(id) if !id.trim().is_empty() => resolve_href(&endpoint.base_url, id)?,
        _ => {
            let calendars = list_calendars(endpoint).await?;
            calendars
                .into_iter()
                .find(|c| c.components.is_empty() || c.components.iter().any(|k| k == "VEVENT"))
                .map(|c| c.id)
                .ok_or_else(|| FolioError::Protocol("no calendars discovered on endpoint".into()))?
        }
    };

    let start_ical = start_dt.format("%Y%m%dT%H%M%SZ");
    let end_ical = end_dt.format("%Y%m%dT%H%M%SZ");
    let report_xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop>
    <d:getetag/>
    <c:calendar-data/>
  </d:prop>
  <c:filter>
    <c:comp-filter name="VCALENDAR">
      <c:comp-filter name="VEVENT">
        <c:time-range start="{start_ical}" end="{end_ical}"/>
      </c:comp-filter>
    </c:comp-filter>
  </c:filter>
</c:calendar-query>"#
    );

    let client = build_http_client()?;
    let responses =
        send_dav_xml(&client, endpoint, &target_url, "REPORT", "1", &report_xml).await?;

    Ok(collect_vevents(
        responses,
        &target_url,
        limit,
        max_body_chars,
        MAX_COLLECTED_CALDAV_ITEMS,
    ))
}

/// Lists `VTODO` tasks from a CalDAV collection.
pub async fn list_vtodo_tasks(
    endpoint: &HttpEndpoint,
    calendar_id: &str,
    include_completed: bool,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<TaskItem>> {
    let target_url = resolve_href(&endpoint.base_url, calendar_id)?;
    if limit == 0 {
        return Ok(Vec::new());
    }
    let report_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop>
    <d:getetag/>
    <c:calendar-data/>
  </d:prop>
  <c:filter>
    <c:comp-filter name="VCALENDAR">
      <c:comp-filter name="VTODO"/>
    </c:comp-filter>
  </c:filter>
</c:calendar-query>"#;

    let client = build_http_client()?;
    let responses = send_dav_xml(&client, endpoint, &target_url, "REPORT", "1", report_xml).await?;

    Ok(collect_vtodos(
        responses,
        &target_url,
        include_completed,
        limit,
        max_body_chars,
        MAX_COLLECTED_CALDAV_ITEMS,
    ))
}

fn collect_vevents(
    responses: Vec<DavResponse>,
    calendar_id: &str,
    limit: usize,
    max_body_chars: usize,
    max_collected: usize,
) -> Vec<CalendarEvent> {
    let mut events = Vec::new();
    for resp in responses {
        let remaining = max_collected.saturating_sub(events.len());
        if remaining == 0 {
            break;
        }
        if let Some(ics_body) = resp.calendar_data {
            events.extend(parse_vevents_bounded(
                &ics_body,
                calendar_id,
                max_body_chars,
                remaining,
            ));
        }
    }
    events.sort_by(|a, b| a.start.cmp(&b.start));
    events.truncate(limit);
    events
}

fn collect_vtodos(
    responses: Vec<DavResponse>,
    list_id: &str,
    include_completed: bool,
    limit: usize,
    max_body_chars: usize,
    max_collected: usize,
) -> Vec<TaskItem> {
    let mut tasks = Vec::new();
    let mut parsed_total = 0usize;
    for resp in responses {
        let remaining = max_collected.saturating_sub(parsed_total);
        if remaining == 0 {
            break;
        }
        if let Some(ics_body) = resp.calendar_data {
            let batch = parse_vtodos_bounded(&ics_body, list_id, max_body_chars, remaining);
            parsed_total = parsed_total.saturating_add(batch.len());
            for task in batch {
                let is_done = task
                    .status
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("COMPLETED"))
                    || task.completed.is_some();
                if include_completed || !is_done {
                    tasks.push(task);
                }
            }
        }
    }
    tasks.sort_by(|a, b| a.due.cmp(&b.due));
    tasks.truncate(limit);
    tasks
}

async fn discover_calendar_home(
    client: &reqwest::Client,
    endpoint: &HttpEndpoint,
    initial: &[DavResponse],
) -> Result<String> {
    if let Some(home) = initial.iter().find_map(|r| r.calendar_home_set.as_deref()) {
        return resolve_href(&endpoint.base_url, home);
    }

    if let Some(principal) = initial
        .iter()
        .find_map(|r| r.current_user_principal.as_deref())
    {
        let principal_url = resolve_href(&endpoint.base_url, principal)?;
        let resp = send_dav_xml(
            client,
            endpoint,
            &principal_url,
            "PROPFIND",
            "0",
            PROPFIND_PRINCIPAL_XML,
        )
        .await?;
        if let Some(home) = resp.iter().find_map(|r| r.calendar_home_set.as_deref()) {
            return resolve_href(&principal_url, home);
        }
    }

    Ok(endpoint.base_url.clone())
}

fn extract_calendars(base_url: &str, responses: &[DavResponse]) -> Vec<CalendarSummary> {
    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();
    for r in responses {
        if out.len() >= MAX_CALENDARS {
            break;
        }
        if !r.resource_types.iter().any(|t| t == "calendar") {
            continue;
        }
        let Ok(id) = resolve_href(base_url, &r.href) else {
            continue;
        };
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let name = r
            .display_name
            .as_deref()
            .map(|n| sanitize_single_line(n, 256))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| sanitize_single_line(&id, 256));
        let description = r
            .description
            .as_deref()
            .map(|d| sanitize_text(d, 2048))
            .filter(|d| !d.is_empty());
        let components: Vec<String> = r
            .supported_components
            .iter()
            .map(|c| sanitize_single_line(c, 64))
            .filter(|c| !c.is_empty())
            .take(MAX_CALENDAR_COMPONENTS)
            .collect();
        out.push(CalendarSummary {
            id,
            name,
            description,
            components,
        });
    }
    out
}

fn resolve_event_query_window(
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

    #[test]
    fn extract_calendars_sanitizes_and_bounds_metadata_and_count() {
        let mut responses = vec![DavResponse {
            href: "/dav/cal-1/".into(),
            display_name: Some("Team\u{E0049}\u{202E}\nCal".into()),
            description: Some("Notes\u{200B} here".into()),
            resource_types: vec!["collection".into(), "calendar".into()],
            supported_components: (0..30).map(|i| format!("VEVENT\u{202E}{i}")).collect(),
            ..DavResponse::default()
        }];
        for i in 0..80 {
            responses.push(DavResponse {
                href: format!("/dav/extra-{i}/"),
                display_name: Some("\u{200B}\u{E0049}".into()),
                resource_types: vec!["calendar".into()],
                ..DavResponse::default()
            });
        }

        let calendars = extract_calendars("https://dav.example.com/dav/", &responses);
        assert_eq!(calendars.len(), MAX_CALENDARS);
        assert_eq!(calendars[0].name, "Team Cal");
        assert_eq!(calendars[0].description.as_deref(), Some("Notes here"));
        assert_eq!(calendars[0].components.len(), MAX_CALENDAR_COMPONENTS);
        assert!(
            calendars[0]
                .components
                .iter()
                .all(|c| !c.contains('\u{202E}'))
        );
        // Empty after sanitization falls back to calendar ID URL.
        assert_eq!(calendars[1].name, "https://dav.example.com/dav/extra-0/");

        // Long calendar URL fallback for missing displayname must still respect the 256-char cap.
        let long_href = format!("/dav/{}/", "c".repeat(400));
        let long_cals = extract_calendars(
            "https://dav.example.com/dav/",
            &[DavResponse {
                href: long_href,
                display_name: None,
                resource_types: vec!["calendar".into()],
                ..DavResponse::default()
            }],
        );
        assert_eq!(long_cals.len(), 1);
        assert!(
            long_cals[0]
                .name
                .ends_with("[... truncated at 256 characters ...]")
        );
    }

    #[test]
    fn collect_vevents_and_vtodos_cap_accumulation_across_responses() {
        let vevent_block = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:e1\nEND:VEVENT\n\
                            BEGIN:VEVENT\nUID:e2\nEND:VEVENT\nBEGIN:VEVENT\nUID:e3\nEND:VEVENT\nEND:VCALENDAR\n";
        let vtodo_block = "BEGIN:VCALENDAR\nBEGIN:VTODO\nUID:t1\nEND:VTODO\n\
                           BEGIN:VTODO\nUID:t2\nEND:VTODO\nBEGIN:VTODO\nUID:t3\nEND:VTODO\nEND:VCALENDAR\n";

        let ev_responses = vec![
            DavResponse {
                calendar_data: Some(vevent_block.into()),
                ..DavResponse::default()
            },
            DavResponse {
                calendar_data: Some(vevent_block.into()),
                ..DavResponse::default()
            },
        ];
        let events = collect_vevents(ev_responses, "https://dav.example.com/cal/", 100, 256, 4);
        assert_eq!(events.len(), 4);

        let todo_responses = vec![
            DavResponse {
                calendar_data: Some(vtodo_block.into()),
                ..DavResponse::default()
            },
            DavResponse {
                calendar_data: Some(vtodo_block.into()),
                ..DavResponse::default()
            },
        ];
        let todos = collect_vtodos(
            todo_responses,
            "https://dav.example.com/cal/",
            true,
            100,
            256,
            4,
        );
        assert_eq!(todos.len(), 4);
    }
}
