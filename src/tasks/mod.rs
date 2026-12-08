//! Unified Tasks client supporting Google Tasks REST API and CalDAV `VTODO` lists.

use serde::Deserialize;

use crate::caldav;
use crate::error::{FolioError, Result};
use crate::model::{HttpEndpoint, TaskItem, TaskListSummary};
use crate::sanitize::sanitize_text;
use crate::webdav::{apply_auth, build_http_client};

#[derive(Debug, Deserialize)]
struct GoogleTaskListsResponse {
    #[serde(default)]
    items: Vec<GoogleTaskList>,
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
        .filter(|c| c.components.is_empty() || c.components.iter().any(|k| k == "VTODO"))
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
    let url = format!(
        "{}/users/@me/lists",
        endpoint.base_url.trim_end_matches('/')
    );
    let resp = apply_auth(client.get(&url), &endpoint.auth)
        .send()
        .await
        .map_err(|err| FolioError::Protocol(format!("Google Tasks request failed: {err}")))?;

    let status = resp.status();
    let body = resp.text().await.map_err(|err| {
        FolioError::Protocol(format!("failed reading Google Tasks response: {err}"))
    })?;
    if !status.is_success() {
        let preview: String = body.chars().take(240).collect();
        return Err(FolioError::Protocol(format!(
            "Google Tasks API returned HTTP {status}: {preview}"
        )));
    }

    let parsed: GoogleTaskListsResponse = serde_json::from_str(&body)
        .map_err(|err| FolioError::Parse(format!("invalid Google Tasks list JSON: {err}")))?;

    Ok(parsed
        .items
        .into_iter()
        .map(|l| TaskListSummary {
            id: l.id,
            name: sanitize_text(&l.title, 256),
        })
        .collect())
}

async fn list_google_tasks(
    endpoint: &HttpEndpoint,
    list_id: &str,
    include_completed: bool,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<TaskItem>> {
    let client = build_http_client()?;
    let url = format!(
        "{}/lists/{}/tasks",
        endpoint.base_url.trim_end_matches('/'),
        url::form_urlencoded::byte_serialize(list_id.as_bytes()).collect::<String>()
    );
    let show_completed = if include_completed { "true" } else { "false" };
    let resp = apply_auth(client.get(&url), &endpoint.auth)
        .query(&[
            ("showCompleted", show_completed),
            ("showHidden", show_completed),
            ("maxResults", &limit.to_string()),
        ])
        .send()
        .await
        .map_err(|err| FolioError::Protocol(format!("Google Tasks request failed: {err}")))?;

    let status = resp.status();
    let body = resp.text().await.map_err(|err| {
        FolioError::Protocol(format!("failed reading Google Tasks response: {err}"))
    })?;
    if !status.is_success() {
        let preview: String = body.chars().take(240).collect();
        return Err(FolioError::Protocol(format!(
            "Google Tasks API returned HTTP {status}: {preview}"
        )));
    }

    let parsed: GoogleTasksResponse = serde_json::from_str(&body)
        .map_err(|err| FolioError::Parse(format!("invalid Google Tasks items JSON: {err}")))?;

    Ok(parsed
        .items
        .into_iter()
        .take(limit)
        .map(|t| TaskItem {
            id: t.id,
            list_id: list_id.to_string(),
            title: sanitize_text(&t.title, 512),
            notes: t.notes.map(|n| sanitize_text(&n, max_body_chars)),
            status: t.status,
            due: t.due,
            completed: t.completed,
        })
        .collect())
}
