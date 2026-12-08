//! Opt-in Tasks write operations (`create_task`, `complete_task`) supporting both
//! Google Tasks REST API and CalDAV `VTODO`.

use std::fmt::Write as _;

use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::caldav::ics::unfold_ical_lines;
use crate::caldav::parse_query_datetime;
use crate::caldav::write::{escape_ical_text, validate_resource_uid};
use crate::error::{FolioError, Result};
use crate::model::{AuthMethod, HttpEndpoint, TaskItem};
use crate::sanitize::sanitize_text;
use crate::tasks::list_task_lists;
use crate::webdav::{
    MAX_RESOURCE_RESPONSE_BYTES, append_path_segments, apply_auth, build_http_client,
    read_bounded_text, read_http_error, redact_parse_error, resolve_href, validate_path_segment,
};

/// Input payload for creating a task.
#[derive(Debug, Clone)]
pub struct NewTask {
    /// Optional task list ID (defaults to first list).
    pub list_id: Option<String>,
    /// Task title.
    pub title: String,
    /// Optional notes/description.
    pub notes: Option<String>,
    /// Optional due timestamp (RFC 3339 or `YYYY-MM-DD`).
    pub due: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GoogleTaskResponse {
    id: String,
    #[serde(default)]
    title: String,
    notes: Option<String>,
    status: Option<String>,
    due: Option<String>,
    completed: Option<String>,
}

/// Creates a task in Google Tasks or a CalDAV `VTODO` list.
pub async fn create_task(
    endpoint: &HttpEndpoint,
    is_google_tasks_api: bool,
    input: &NewTask,
) -> Result<TaskItem> {
    let title = input.title.trim();
    if title.is_empty() {
        return Err(FolioError::InvalidArgument(
            "task title must not be empty".into(),
        ));
    }

    let list_id = resolve_list_id(endpoint, is_google_tasks_api, input.list_id.as_deref()).await?;

    if is_google_tasks_api {
        create_google_task(endpoint, &list_id, input).await
    } else {
        create_caldav_vtodo(endpoint, &list_id, input).await
    }
}

/// Marks a task completed in Google Tasks or a CalDAV `VTODO` list.
pub async fn complete_task(
    endpoint: &HttpEndpoint,
    is_google_tasks_api: bool,
    list_id: Option<&str>,
    task_id: &str,
) -> Result<TaskItem> {
    let trimmed_id = task_id.trim();
    if trimmed_id.is_empty() {
        return Err(FolioError::InvalidArgument(
            "task_id must not be empty".into(),
        ));
    }
    let resolved_list = resolve_list_id(endpoint, is_google_tasks_api, list_id).await?;

    if is_google_tasks_api {
        complete_google_task(endpoint, &resolved_list, trimmed_id).await
    } else {
        complete_caldav_vtodo(endpoint, &resolved_list, trimmed_id).await
    }
}

async fn resolve_list_id(
    endpoint: &HttpEndpoint,
    is_google_tasks_api: bool,
    list_id: Option<&str>,
) -> Result<String> {
    let trimmed = list_id.map(str::trim).filter(|s| !s.is_empty());
    if is_google_tasks_api {
        if let Some(id) = trimmed {
            return validate_path_segment(id, "task list_id");
        }
        let lists = list_task_lists(endpoint, true).await?;
        return lists
            .into_iter()
            .next()
            .map(|l| l.id)
            .ok_or_else(|| FolioError::Protocol("no task lists found for account".into()));
    }

    let explicit = trimmed
        .map(|id| {
            let resolved = resolve_href(&endpoint.base_url, id)?;
            let parsed = url::Url::parse(&resolved).map_err(|err| {
                FolioError::InvalidArgument(format!("invalid task list_id URL: {err}"))
            })?;
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(FolioError::InvalidArgument(
                    "task list_id must not contain query or fragment components".into(),
                ));
            }
            Ok(resolved)
        })
        .transpose()?;

    let lists = list_task_lists(endpoint, false).await?;
    if let Some(candidate) = explicit {
        let normalized = candidate.trim_end_matches('/');
        return lists
            .into_iter()
            .find(|l| l.id.trim_end_matches('/') == normalized)
            .map(|l| l.id)
            .ok_or_else(|| {
                FolioError::InvalidArgument(
                    "list_id does not match any discovered VTODO task list on this account".into(),
                )
            });
    }
    lists
        .into_iter()
        .next()
        .map(|l| l.id)
        .ok_or_else(|| FolioError::Protocol("no task lists found for account".into()))
}

async fn create_google_task(
    endpoint: &HttpEndpoint,
    list_id: &str,
    input: &NewTask,
) -> Result<TaskItem> {
    let safe_list = validate_path_segment(list_id, "task list_id")?;
    let client = build_http_client()?;
    let url = append_path_segments(&endpoint.base_url, &["lists", &safe_list, "tasks"])?;

    let due_rfc3339 = match input
        .due
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(parse_query_datetime(Some(raw), Utc::now())?.to_rfc3339()),
        None => None,
    };

    let mut payload = json!({ "title": input.title.trim() });
    if let Some(notes) = input
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["notes"] = json!(notes);
    }
    if let Some(due) = due_rfc3339 {
        payload["due"] = json!(due);
    }

    let resp = apply_auth(client.post(&url), &endpoint.auth)
        .json(&payload)
        .send()
        .await
        .map_err(|err| FolioError::Protocol(format!("Google Tasks POST failed: {err}")))?;

    parse_google_task_response(&endpoint.auth, resp, list_id).await
}

async fn complete_google_task(
    endpoint: &HttpEndpoint,
    list_id: &str,
    task_id: &str,
) -> Result<TaskItem> {
    let safe_list = validate_path_segment(list_id, "task list_id")?;
    let safe_task = validate_path_segment(task_id, "task_id")?;
    let client = build_http_client()?;
    let url = append_path_segments(
        &endpoint.base_url,
        &["lists", &safe_list, "tasks", &safe_task],
    )?;

    let payload = json!({
        "status": "completed",
        "completed": Utc::now().to_rfc3339()
    });

    let resp = apply_auth(client.patch(&url), &endpoint.auth)
        .json(&payload)
        .send()
        .await
        .map_err(|err| FolioError::Protocol(format!("Google Tasks PATCH failed: {err}")))?;

    parse_google_task_response(&endpoint.auth, resp, list_id).await
}

async fn parse_google_task_response(
    auth: &AuthMethod,
    resp: reqwest::Response,
    list_id: &str,
) -> Result<TaskItem> {
    if !resp.status().is_success() {
        return Err(read_http_error("Google Tasks write", auth, resp).await);
    }
    let body = read_bounded_text(resp, MAX_RESOURCE_RESPONSE_BYTES, "Google Tasks").await?;
    let parsed: GoogleTaskResponse = serde_json::from_str(&body).map_err(|err| {
        let detail = redact_parse_error(&err.to_string(), auth);
        FolioError::Parse(format!("invalid Google Task JSON: {detail}"))
    })?;

    Ok(TaskItem {
        id: parsed.id,
        list_id: list_id.to_string(),
        title: sanitize_text(&parsed.title, 512),
        notes: parsed.notes.map(|n| sanitize_text(&n, 8192)),
        status: parsed.status,
        due: parsed.due,
        completed: parsed.completed,
    })
}

async fn create_caldav_vtodo(
    endpoint: &HttpEndpoint,
    list_id: &str,
    input: &NewTask,
) -> Result<TaskItem> {
    let list_url = resolve_href(&endpoint.base_url, list_id)?;
    let uid = format!("{}@folio-mcp", Uuid::new_v4());
    let dtstamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let due_dt = match input
        .due
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(parse_query_datetime(Some(raw), Utc::now())?),
        None => None,
    };

    let mut ics = String::with_capacity(384);
    ics.push_str("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//folio-mcp//CalDAV Client//EN\r\n");
    ics.push_str("BEGIN:VTODO\r\n");
    let _ = write!(ics, "UID:{uid}\r\nDTSTAMP:{dtstamp}\r\n");
    let _ = write!(ics, "SUMMARY:{}\r\n", escape_ical_text(input.title.trim()));
    ics.push_str("STATUS:NEEDS-ACTION\r\n");
    if let Some(notes) = input
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(ics, "DESCRIPTION:{}\r\n", escape_ical_text(notes));
    }
    if let Some(due) = due_dt {
        let _ = write!(ics, "DUE:{}\r\n", due.format("%Y%m%dT%H%M%SZ"));
    }
    ics.push_str("END:VTODO\r\nEND:VCALENDAR\r\n");

    let filename = format!("{uid}.ics");
    let target_url = append_path_segments(&list_url, &[&filename])?;
    let client = build_http_client()?;
    let resp = apply_auth(client.put(&target_url), &endpoint.auth)
        .header("Content-Type", "text/calendar; charset=utf-8")
        .header("If-None-Match", "*")
        .body(ics)
        .send()
        .await
        .map_err(|err| FolioError::Protocol(format!("CalDAV PUT VTODO failed: {err}")))?;

    if !resp.status().is_success() {
        return Err(read_http_error("CalDAV PUT VTODO", &endpoint.auth, resp).await);
    }

    Ok(TaskItem {
        id: uid,
        list_id: list_url,
        title: input.title.trim().to_string(),
        notes: input.notes.clone().filter(|s| !s.trim().is_empty()),
        status: Some("NEEDS-ACTION".to_string()),
        due: due_dt.map(|d| d.to_rfc3339()),
        completed: None,
    })
}

async fn complete_caldav_vtodo(
    endpoint: &HttpEndpoint,
    list_id: &str,
    task_id: &str,
) -> Result<TaskItem> {
    let safe_uid = validate_resource_uid(task_id)?;
    let list_url = resolve_href(&endpoint.base_url, list_id)?;
    let filename = format!("{safe_uid}.ics");
    let target_url = append_path_segments(&list_url, &[&filename])?;

    let client = build_http_client()?;
    let get_resp = apply_auth(client.get(&target_url), &endpoint.auth)
        .send()
        .await
        .map_err(|err| FolioError::Protocol(format!("CalDAV GET VTODO failed: {err}")))?;
    if !get_resp.status().is_success() {
        return Err(read_http_error("CalDAV GET VTODO", &endpoint.auth, get_resp).await);
    }
    let etag = get_resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|tag| !tag.is_empty() && !tag.starts_with("W/") && !tag.starts_with("w/"))
        .map(ToString::to_string);
    let existing = read_bounded_text(get_resp, MAX_RESOURCE_RESPONSE_BYTES, "CalDAV VTODO").await?;

    let now = Utc::now();
    let updated = mark_vtodo_completed_ics(&existing, now)?;
    let parsed_item = crate::caldav::ics::parse_vtodos(&updated, &list_url, 8192)
        .into_iter()
        .next();

    let mut put = apply_auth(client.put(&target_url), &endpoint.auth)
        .header("Content-Type", "text/calendar; charset=utf-8");
    if let Some(tag) = etag {
        put = put.header("If-Match", tag);
    }
    let put_resp =
        put.body(updated).send().await.map_err(|err| {
            FolioError::Protocol(format!("CalDAV PUT completed VTODO failed: {err}"))
        })?;
    if !put_resp.status().is_success() {
        return Err(read_http_error("CalDAV PUT completed VTODO", &endpoint.auth, put_resp).await);
    }

    Ok(parsed_item.unwrap_or(TaskItem {
        id: safe_uid,
        list_id: list_url,
        title: "(completed task)".into(),
        notes: None,
        status: Some("COMPLETED".into()),
        due: None,
        completed: Some(now.to_rfc3339()),
    }))
}

/// Rewrites an existing `VTODO` iCalendar string to set `STATUS:COMPLETED` and `COMPLETED`.
///
/// Unfolds RFC 5545 folded lines first, handles parameterized `STATUS;...` and `COMPLETED;...`
/// properties without emitting duplicates, leaves nested `VALARM` components untouched, and
/// returns [`FolioError::Parse`] if the payload contains no complete `VTODO` component.
pub fn mark_vtodo_completed_ics(ics: &str, completed_at: chrono::DateTime<Utc>) -> Result<String> {
    let stamp = completed_at.format("%Y%m%dT%H%M%SZ");
    let lines = unfold_ical_lines(ics);
    let mut out = String::with_capacity(ics.len() + 64);
    let mut vtodo_depth = 0usize;
    let mut saw_status = false;
    let mut saw_completed = false;
    let mut found_vtodo = false;

    for line in lines {
        let upper = line.to_ascii_uppercase();
        if vtodo_depth == 0 && upper == "BEGIN:VTODO" {
            vtodo_depth = 1;
            saw_status = false;
            saw_completed = false;
            found_vtodo = true;
            out.push_str(&line);
            out.push_str("\r\n");
            continue;
        }
        if vtodo_depth > 0 {
            if upper.starts_with("BEGIN:") {
                vtodo_depth += 1;
            } else if upper == "END:VTODO" && vtodo_depth == 1 {
                if !saw_status {
                    out.push_str("STATUS:COMPLETED\r\n");
                }
                if !saw_completed {
                    let _ = write!(out, "COMPLETED:{stamp}\r\n");
                }
                vtodo_depth = 0;
            } else if upper.starts_with("END:") {
                vtodo_depth = vtodo_depth.saturating_sub(1);
            } else if vtodo_depth == 1
                && let Some(prop) = ical_property_name(&line)
            {
                if prop.eq_ignore_ascii_case("STATUS") {
                    if !saw_status {
                        saw_status = true;
                        out.push_str("STATUS:COMPLETED\r\n");
                    }
                    continue;
                }
                if prop.eq_ignore_ascii_case("COMPLETED") {
                    if !saw_completed {
                        saw_completed = true;
                        let _ = write!(out, "COMPLETED:{stamp}\r\n");
                    }
                    continue;
                }
            }
        }
        out.push_str(&line);
        out.push_str("\r\n");
    }

    if !found_vtodo || vtodo_depth != 0 {
        return Err(FolioError::Parse(
            "CalDAV resource does not contain a complete VTODO component".into(),
        ));
    }
    Ok(out)
}

fn ical_property_name(line: &str) -> Option<&str> {
    let (key_part, _) = line.split_once(':')?;
    let name = key_part.split(';').next()?.trim();
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_vtodo_completed_handles_folded_parameterized_and_valarm() {
        let ics = "BEGIN:VCALENDAR\r\n\
BEGIN:VTODO\r\n\
UID:todo-1@folio-mcp\r\n\
SUMMARY:Folded task\r\n\
STATUS:\r\n NEEDS-ACTION\r\n\
COMPLETED;VALUE=DATE-TIME:20250101T000000Z\r\n\
BEGIN:VALARM\r\n\
ACTION:DISPLAY\r\n\
STATUS:CANCELLED\r\n\
END:VALARM\r\n\
END:VTODO\r\n\
END:VCALENDAR\r\n";
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-08T12:00:00Z")
            .expect("valid time")
            .with_timezone(&Utc);
        let updated = mark_vtodo_completed_ics(ics, now).expect("rewrite vtodo");
        assert_eq!(updated.matches("STATUS:COMPLETED\r\n").count(), 1);
        assert_eq!(updated.matches("COMPLETED:20261208T120000Z\r\n").count(), 1);
        assert!(!updated.contains("NEEDS-ACTION"));
        assert!(!updated.contains("COMPLETED;VALUE=DATE-TIME"));
        assert!(
            updated
                .contains("BEGIN:VALARM\r\nACTION:DISPLAY\r\nSTATUS:CANCELLED\r\nEND:VALARM\r\n")
        );
    }

    #[test]
    fn mark_vtodo_completed_rejects_missing_vtodo() {
        let now = Utc::now();
        assert!(mark_vtodo_completed_ics("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", now).is_err());
    }
}
