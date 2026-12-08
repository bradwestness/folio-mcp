//! Unified Tasks client supporting Google Tasks REST API and CalDAV `VTODO` lists.

pub mod write;

use std::collections::HashSet;

use serde::Deserialize;

use crate::caldav;
use crate::error::{FolioError, Result};
use crate::model::{HttpEndpoint, TaskItem, TaskListSummary};
use crate::sanitize::{sanitize_single_line, sanitize_text};
use crate::webdav::{
    MAX_RESOURCE_RESPONSE_BYTES, append_path_segments, apply_auth, build_http_client,
    read_bounded_text, read_http_error, redact_parse_error, validate_path_segment,
};

const GOOGLE_TASKS_MAX_PAGE_SIZE: usize = 100;
const MAX_GOOGLE_TASK_PAGES: usize = 20;
const MAX_GOOGLE_TASK_LISTS: usize = 200;

#[derive(Debug, Deserialize)]
struct GoogleTaskListsResponse {
    #[serde(default)]
    items: Vec<GoogleTaskList>,
    #[serde(default, rename = "nextPageToken")]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GoogleTaskList {
    id: String,
    title: String,
}

#[derive(Debug, Deserialize)]
struct GoogleTasksResponse {
    #[serde(default)]
    items: Vec<GoogleTask>,
    #[serde(default, rename = "nextPageToken")]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GoogleTask {
    id: String,
    #[serde(default)]
    title: String,
    notes: Option<String>,
    status: Option<String>,
    due: Option<String>,
    completed: Option<String>,
}

/// Lists available task lists for an account.
pub async fn list_task_lists(
    endpoint: &HttpEndpoint,
    is_google_tasks_api: bool,
) -> Result<Vec<TaskListSummary>> {
    if is_google_tasks_api {
        return list_google_task_lists(endpoint).await;
    }

    let calendars = caldav::list_calendars(endpoint).await?;
    Ok(calendars
        .into_iter()
        .filter(|c| {
            c.components.is_empty() || c.components.iter().any(|k| k.eq_ignore_ascii_case("VTODO"))
        })
        .map(|c| TaskListSummary {
            id: c.id,
            name: c.name,
        })
        .collect())
}

/// Lists tasks within a task list (or the first available task list when `list_id` is omitted).
pub async fn list_tasks(
    endpoint: &HttpEndpoint,
    is_google_tasks_api: bool,
    list_id: Option<&str>,
    include_completed: bool,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<TaskItem>> {
    let resolved_list = if let Some(id) = list_id.map(str::trim).filter(|s| !s.is_empty()) {
        id.to_string()
    } else {
        let lists = list_task_lists(endpoint, is_google_tasks_api).await?;
        lists
            .into_iter()
            .next()
            .map(|l| l.id)
            .ok_or_else(|| FolioError::Protocol("no task lists found for account".into()))?
    };

    if is_google_tasks_api {
        list_google_tasks(
            endpoint,
            &resolved_list,
            include_completed,
            limit,
            max_body_chars,
        )
        .await
    } else {
        caldav::list_vtodo_tasks(
            endpoint,
            &resolved_list,
            include_completed,
            limit,
            max_body_chars,
        )
        .await
    }
}

async fn list_google_task_lists(endpoint: &HttpEndpoint) -> Result<Vec<TaskListSummary>> {
    let client = build_http_client()?;
    let url = append_path_segments(&endpoint.base_url, &["users", "@me", "lists"])?;
    let max_results = GOOGLE_TASKS_MAX_PAGE_SIZE.to_string();

    let mut lists = Vec::new();
    let mut page_token: Option<String> = None;
    let mut seen_tokens = HashSet::new();

    for _ in 0..MAX_GOOGLE_TASK_PAGES {
        let mut params = vec![("maxResults", max_results.as_str())];
        if let Some(ref token) = page_token {
            params.push(("pageToken", token.as_str()));
        }

        let resp = apply_auth(client.get(&url), &endpoint.auth)
            .query(&params)
            .send()
            .await
            .map_err(|err| FolioError::Protocol(format!("Google Tasks request failed: {err}")))?;

        if !resp.status().is_success() {
            return Err(read_http_error("Google Tasks API", &endpoint.auth, resp).await);
        }
        let body = read_bounded_text(resp, MAX_RESOURCE_RESPONSE_BYTES, "Google Tasks").await?;

        let parsed: GoogleTaskListsResponse = serde_json::from_str(&body).map_err(|err| {
            let detail = redact_parse_error(&err.to_string(), &endpoint.auth);
            FolioError::Parse(format!("invalid Google Tasks list JSON: {detail}"))
        })?;

        for l in parsed.items {
            if lists.len() >= MAX_GOOGLE_TASK_LISTS {
                break;
            }
            lists.push(TaskListSummary {
                id: sanitize_single_line(&l.id, 256),
                name: sanitize_single_line(&l.title, 256),
            });
        }

        if lists.len() >= MAX_GOOGLE_TASK_LISTS {
            break;
        }
        let Some(next) = parsed
            .next_page_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
        else {
            break;
        };
        if !seen_tokens.insert(next.clone()) {
            break;
        }
        page_token = Some(next);
    }

    Ok(lists)
}

async fn list_google_tasks(
    endpoint: &HttpEndpoint,
    list_id: &str,
    include_completed: bool,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<TaskItem>> {
    let safe_list = validate_path_segment(list_id, "task list_id")?;
    if limit == 0 {
        return Ok(Vec::new());
    }

    let client = build_http_client()?;
    let url = append_path_segments(&endpoint.base_url, &["lists", &safe_list, "tasks"])?;
    let show_completed = if include_completed { "true" } else { "false" };
    // Google Tasks slices `maxResults` before filtering out completed/hidden items;
    // fetch full 100-item pages when filtering so sparse pages finish in fewer round-trips.
    let page_size = if include_completed {
        limit.clamp(1, GOOGLE_TASKS_MAX_PAGE_SIZE)
    } else {
        GOOGLE_TASKS_MAX_PAGE_SIZE
    };
    let max_results = page_size.to_string();

    let mut tasks = Vec::new();
    let mut page_token: Option<String> = None;
    let mut seen_tokens = HashSet::new();

    for _ in 0..MAX_GOOGLE_TASK_PAGES {
        let mut params = vec![
            ("showCompleted", show_completed),
            ("showHidden", show_completed),
            ("maxResults", max_results.as_str()),
        ];
        if let Some(ref token) = page_token {
            params.push(("pageToken", token.as_str()));
        }

        let resp = apply_auth(client.get(&url), &endpoint.auth)
            .query(&params)
            .send()
            .await
            .map_err(|err| FolioError::Protocol(format!("Google Tasks request failed: {err}")))?;

        if !resp.status().is_success() {
            return Err(read_http_error("Google Tasks API", &endpoint.auth, resp).await);
        }
        let body = read_bounded_text(resp, MAX_RESOURCE_RESPONSE_BYTES, "Google Tasks").await?;

        let parsed: GoogleTasksResponse = serde_json::from_str(&body).map_err(|err| {
            let detail = redact_parse_error(&err.to_string(), &endpoint.auth);
            FolioError::Parse(format!("invalid Google Tasks items JSON: {detail}"))
        })?;

        for t in parsed.items {
            if tasks.len() >= limit {
                break;
            }
            tasks.push(TaskItem {
                id: sanitize_single_line(&t.id, 256),
                list_id: safe_list.clone(),
                title: sanitize_single_line(&t.title, 512),
                notes: t
                    .notes
                    .map(|n| sanitize_text(&n, max_body_chars))
                    .filter(|n| !n.is_empty()),
                status: t
                    .status
                    .map(|s| sanitize_single_line(&s, 64))
                    .filter(|s| !s.is_empty()),
                due: t
                    .due
                    .map(|d| sanitize_single_line(&d, 128))
                    .filter(|d| !d.is_empty()),
                completed: t
                    .completed
                    .map(|c| sanitize_single_line(&c, 128))
                    .filter(|c| !c.is_empty()),
            });
        }

        if tasks.len() >= limit {
            break;
        }
        let Some(next) = parsed
            .next_page_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
        else {
            break;
        };
        if !seen_tokens.insert(next.clone()) {
            break;
        }
        page_token = Some(next);
    }

    Ok(tasks)
}
