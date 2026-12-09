//! CalDAV client (`PROPFIND` discovery + `calendar-query` `REPORT` for `VEVENT` & `VTODO`).

mod datetime;
pub mod ics;
mod query;
mod recurrence;
mod recurrence_override;
mod rrule;
mod rrule_calendar;
mod rrule_parse;
mod rrule_period;
mod tz;
pub mod write;

use std::collections::HashSet;

use chrono::{DateTime, Utc};

use crate::caldav::datetime::TimeWindow;
pub(crate) use crate::caldav::datetime::TimeWindow as CalTimeWindow;
use crate::caldav::ics::{expand_vevents_with_budget, parse_vtodos_bounded};
pub use crate::caldav::query::parse_query_datetime;
pub(crate) use crate::caldav::query::resolve_event_query_window;
use crate::caldav::recurrence::compact_expanded;
pub(crate) use crate::caldav::recurrence::{RawVevent, expand_raw_vevents};
pub(crate) use crate::caldav::rrule::MAX_EXPANSION_WORK_TOTAL;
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
        start_dt,
        end_dt,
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
    win_start: DateTime<Utc>,
    win_end: DateTime<Utc>,
    limit: usize,
    max_body_chars: usize,
    max_collected: usize,
) -> Vec<CalendarEvent> {
    let effective_limit = limit.min(max_collected);
    if effective_limit == 0 {
        return Vec::new();
    }
    let win = TimeWindow {
        start: win_start,
        end: win_end,
    };
    let compact_threshold = effective_limit.saturating_mul(2);
    let mut events = Vec::new();
    let mut parsed_total = 0usize;
    let mut work_budget = MAX_EXPANSION_WORK_TOTAL;

    for resp in responses {
        let parse_remaining = max_collected.saturating_sub(parsed_total);
        if parse_remaining == 0 {
            break;
        }
        if let Some(ics_body) = resp.calendar_data {
            let (batch, parsed_count) = expand_vevents_with_budget(
                &ics_body,
                calendar_id,
                win,
                max_body_chars,
                parse_remaining,
                effective_limit,
                &mut work_budget,
            );
            parsed_total = parsed_total.saturating_add(parsed_count);
            events.extend(batch);
            if events.len() > compact_threshold {
                compact_expanded(&mut events, effective_limit);
            }
        }
    }
    compact_expanded(&mut events, effective_limit);
    events.into_iter().map(|e| e.event).collect()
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let win_start = DateTime::parse_from_rfc3339("2026-12-08T00:00:00Z")
            .expect("s")
            .to_utc();
        let win_end = DateTime::parse_from_rfc3339("2026-12-15T00:00:00Z")
            .expect("e")
            .to_utc();
        let events = collect_vevents(
            ev_responses,
            "https://dav.example.com/cal/",
            win_start,
            win_end,
            100,
            256,
            4,
        );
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
