//! CalDAV client (`PROPFIND` discovery + `calendar-query` `REPORT` for `VEVENT` & `VTODO`).

pub mod ics;
pub mod write;

use chrono::{DateTime, Datelike, Duration, Utc};

use crate::caldav::ics::{parse_vevents, parse_vtodos};
use crate::error::{FolioError, Result};
use crate::model::{CalendarEvent, CalendarSummary, HttpEndpoint, TaskItem};
use crate::webdav::{DavResponse, build_http_client, resolve_href, send_dav_xml};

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

    let now = Utc::now();
    let start_dt = parse_query_datetime(start, now)?;
    let default_end = start_dt
        .checked_add_signed(Duration::days(7))
        .ok_or_else(|| FolioError::InvalidArgument("event query start is out of range".into()))?;
    let end_dt = parse_query_datetime(end, default_end)?;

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

    let mut events = Vec::new();
    for resp in responses {
        if let Some(ics_body) = resp.calendar_data {
            events.extend(parse_vevents(&ics_body, &target_url, max_body_chars));
        }
    }
    events.sort_by(|a, b| a.start.cmp(&b.start));
    events.truncate(limit);
    Ok(events)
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

    let mut tasks = Vec::new();
    for resp in responses {
        if let Some(ics_body) = resp.calendar_data {
            for task in parse_vtodos(&ics_body, &target_url, max_body_chars) {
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
    Ok(tasks)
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
    for r in responses {
        if !r.resource_types.iter().any(|t| t == "calendar") {
            continue;
        }
        let Ok(id) = resolve_href(base_url, &r.href) else {
            continue;
        };
        let name = r
            .display_name
            .clone()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| id.clone());
        out.push(CalendarSummary {
            id,
            name,
            description: r.description.clone(),
            components: r.supported_components.clone(),
        });
    }
    out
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
