//! Opt-in MCP write tool definitions and policy-enforced dispatcher.
//!
//! Write tools are omitted from `tools/list` unless explicitly enabled in [`WritesConfig`],
//! and every write call re-verifies the corresponding scope at runtime.

use serde_json::{Value, json};

use crate::accounts::AccountManager;
use crate::caldav::write::{self as caldav_write, NewCalendarEvent};
use crate::carddav::write::{self as carddav_write, NewContact};
use crate::config::WritesConfig;
use crate::error::{FolioError, Result};
use crate::mail::smtp;
use crate::mail::write::{self as mail_write, MailTriageAction, OutboundEmail};
use crate::tasks::write::{self as tasks_write, NewTask};

/// Returns MCP tool definitions for all currently enabled write scopes.
#[must_use]
pub fn write_tool_definitions(writes: &WritesConfig) -> Vec<Value> {
    let mut tools = Vec::new();
    let reversible = write_annotations(false);
    let destructive = write_annotations(true);

    if writes.drafts {
        tools.push(create_draft_schema(&reversible));
    }
    if writes.triage {
        tools.push(triage_message_schema(&reversible));
    }
    if writes.calendar {
        tools.push(create_event_schema(&reversible));
        tools.push(delete_event_schema(&destructive));
    }
    if writes.contacts {
        tools.push(create_contact_schema(&reversible));
    }
    if writes.tasks {
        tools.push(create_task_schema(&reversible));
        tools.push(complete_task_schema(&reversible));
    }
    if writes.send {
        tools.push(send_email_schema(&destructive));
    }
    tools
}

/// Returns `true` if `name` is a known write tool name.
#[must_use]
pub fn is_write_tool(name: &str) -> bool {
    matches!(
        name,
        "create_draft"
            | "triage_message"
            | "create_event"
            | "delete_event"
            | "create_contact"
            | "create_task"
            | "complete_task"
            | "send_email"
    )
}

/// Dispatches an opt-in write tool after verifying its scope is enabled in [`WritesConfig`].
pub async fn dispatch_write_tool(
    manager: &AccountManager,
    name: &str,
    args: &Value,
) -> Result<Value> {
    let writes = &manager.config().writes;
    match name {
        "create_draft" => {
            require_scope(writes.drafts, "drafts (--allow-drafts)")?;
            handle_create_draft(manager, args).await
        }
        "triage_message" => {
            require_scope(writes.triage, "triage (--allow-triage)")?;
            handle_triage_message(manager, args).await
        }
        "create_event" => {
            require_scope(writes.calendar, "calendar (--allow-calendar-writes)")?;
            handle_create_event(manager, args).await
        }
        "delete_event" => {
            require_scope(writes.calendar, "calendar (--allow-calendar-writes)")?;
            handle_delete_event(manager, args).await
        }
        "create_contact" => {
            require_scope(writes.contacts, "contacts (--allow-contact-writes)")?;
            handle_create_contact(manager, args).await
        }
        "create_task" => {
            require_scope(writes.tasks, "tasks (--allow-task-writes)")?;
            handle_create_task(manager, args).await
        }
        "complete_task" => {
            require_scope(writes.tasks, "tasks (--allow-task-writes)")?;
            handle_complete_task(manager, args).await
        }
        "send_email" => {
            require_scope(writes.send, "send (--allow-send)")?;
            handle_send_email(manager, args).await
        }
        other => Err(FolioError::InvalidArgument(format!(
            "unknown write tool '{other}'"
        ))),
    }
}

async fn handle_create_draft(manager: &AccountManager, args: &Value) -> Result<Value> {
    let account = req_str(args, "account")?;
    let from = manager.resolve_account_email(account).await?;
    let email = OutboundEmail {
        from,
        to: req_str_array(args, "to")?,
        cc: opt_str_array(args, "cc")?,
        subject: req_str(args, "subject")?.to_string(),
        body: req_body(args, "body")?,
        in_reply_to: opt_str(args, "in_reply_to").map(ToString::to_string),
    };
    let ep = manager.resolve_imap(account).await?;
    let (mailbox, message_id) =
        mail_write::create_draft(&ep, &email, opt_str(args, "drafts_mailbox")).await?;
    Ok(json!({
        "status": "draft_created",
        "mailbox": mailbox,
        "message_id": message_id
    }))
}

async fn handle_triage_message(manager: &AccountManager, args: &Value) -> Result<Value> {
    let account = req_str(args, "account")?;
    let mailbox = opt_str(args, "mailbox").unwrap_or("INBOX");
    let uid = req_u32(args, "uid")?;
    let action_name = req_str(args, "action")?;
    let action = match action_name {
        "mark_read" => MailTriageAction::MarkRead,
        "mark_unread" => MailTriageAction::MarkUnread,
        "star" => MailTriageAction::Star,
        "unstar" => MailTriageAction::Unstar,
        "archive" => MailTriageAction::Archive,
        "add_label" => {
            let label = req_str(args, "label")?;
            MailTriageAction::AddLabel(label.to_string())
        }
        other => {
            return Err(FolioError::InvalidArgument(format!(
                "unknown triage action '{other}' (expected mark_read, mark_unread, star, unstar, archive, or add_label)"
            )));
        }
    };
    let ep = manager.resolve_imap(account).await?;
    let detail = mail_write::triage_message(&ep, mailbox, uid, &action).await?;
    Ok(json!({
        "status": "ok",
        "mailbox": mailbox,
        "uid": uid,
        "detail": detail
    }))
}

async fn handle_create_event(manager: &AccountManager, args: &Value) -> Result<Value> {
    let account = req_str(args, "account")?;
    let input = NewCalendarEvent {
        calendar_id: opt_str(args, "calendar_id").map(ToString::to_string),
        summary: req_str(args, "summary")?.to_string(),
        start: req_str(args, "start")?.to_string(),
        end: opt_str(args, "end").map(ToString::to_string),
        location: opt_str(args, "location").map(ToString::to_string),
        description: opt_str(args, "description").map(ToString::to_string),
        attendees: opt_str_array(args, "attendees")?,
    };
    let ep = manager.resolve_caldav(account).await?;
    let event = caldav_write::create_event(&ep, &input).await?;
    Ok(json!({ "event": event }))
}

async fn handle_delete_event(manager: &AccountManager, args: &Value) -> Result<Value> {
    let account = req_str(args, "account")?;
    let uid = req_str(args, "uid")?;
    let ep = manager.resolve_caldav(account).await?;
    let deleted_uid = caldav_write::delete_event(&ep, opt_str(args, "calendar_id"), uid).await?;
    Ok(json!({ "status": "deleted", "uid": deleted_uid }))
}

async fn handle_create_contact(manager: &AccountManager, args: &Value) -> Result<Value> {
    let account = req_str(args, "account")?;
    let input = NewContact {
        full_name: req_str(args, "full_name")?.to_string(),
        emails: opt_str_array(args, "emails")?,
        phones: opt_str_array(args, "phones")?,
        organization: opt_str(args, "organization").map(ToString::to_string),
        title: opt_str(args, "title").map(ToString::to_string),
        note: opt_str(args, "note").map(ToString::to_string),
    };
    let ep = manager.resolve_carddav(account).await?;
    let contact = carddav_write::create_contact(&ep, &input).await?;
    Ok(json!({ "contact": contact }))
}

async fn handle_create_task(manager: &AccountManager, args: &Value) -> Result<Value> {
    let account = req_str(args, "account")?;
    let input = NewTask {
        list_id: opt_str(args, "list_id").map(ToString::to_string),
        title: req_str(args, "title")?.to_string(),
        notes: opt_str(args, "notes").map(ToString::to_string),
        due: opt_str(args, "due").map(ToString::to_string),
    };
    let (ep, is_google) = manager.resolve_tasks(account).await?;
    let task = tasks_write::create_task(&ep, is_google, &input).await?;
    Ok(json!({ "task": task }))
}

async fn handle_complete_task(manager: &AccountManager, args: &Value) -> Result<Value> {
    let account = req_str(args, "account")?;
    let task_id = req_str(args, "task_id")?;
    let (ep, is_google) = manager.resolve_tasks(account).await?;
    let task =
        tasks_write::complete_task(&ep, is_google, opt_str(args, "list_id"), task_id).await?;
    Ok(json!({ "task": task }))
}

async fn handle_send_email(manager: &AccountManager, args: &Value) -> Result<Value> {
    let account = req_str(args, "account")?;
    let ep = manager.resolve_smtp(account).await?;
    let email = OutboundEmail {
        from: ep.from_address.clone(),
        to: req_str_array(args, "to")?,
        cc: opt_str_array(args, "cc")?,
        subject: req_str(args, "subject")?.to_string(),
        body: req_body(args, "body")?,
        in_reply_to: opt_str(args, "in_reply_to").map(ToString::to_string),
    };
    let message_id = smtp::send_email(&ep, &email).await?;
    Ok(json!({
        "status": "sent",
        "from": ep.from_address,
        "to": email.to,
        "message_id": message_id
    }))
}

fn require_scope(enabled: bool, label: &'static str) -> Result<()> {
    if enabled {
        Ok(())
    } else {
        Err(FolioError::WriteDisabled(label))
    }
}

fn write_annotations(destructive: bool) -> Value {
    json!({
        "readOnlyHint": false,
        "destructiveHint": destructive,
        "idempotentHint": false,
        "openWorldHint": true
    })
}

fn create_draft_schema(ann: &Value) -> Value {
    json!({
        "name": "create_draft",
        "description": "Save a plain-text email draft to the account's Drafts folder via IMAP APPEND (does NOT send).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account": { "type": "string", "description": "Account ID or email address." },
                "to": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "Recipient email addresses." },
                "cc": { "type": "array", "items": { "type": "string" }, "description": "Optional CC email addresses." },
                "subject": { "type": "string", "description": "Subject line." },
                "body": { "type": "string", "description": "Plain-text message body." },
                "in_reply_to": { "type": "string", "description": "Optional RFC 5322 Message-ID being replied to." },
                "drafts_mailbox": { "type": "string", "description": "Optional explicit Drafts mailbox name." }
            },
            "required": ["account", "to", "subject", "body"],
            "additionalProperties": false
        },
        "annotations": ann
    })
}

fn triage_message_schema(ann: &Value) -> Value {
    json!({
        "name": "triage_message",
        "description": "Perform a reversible triage action on an email (mark_read, mark_unread, star, unstar, archive, or add_label).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account": { "type": "string", "description": "Account ID or email address." },
                "mailbox": { "type": "string", "description": "Mailbox containing the message (default INBOX)." },
                "uid": { "type": "integer", "minimum": 1, "description": "IMAP UID from search_messages." },
                "action": { "type": "string", "enum": ["mark_read", "mark_unread", "star", "unstar", "archive", "add_label"] },
                "label": { "type": "string", "description": "Label or folder name (required when action is 'add_label')." }
            },
            "required": ["account", "uid", "action"],
            "additionalProperties": false
        },
        "annotations": ann
    })
}

fn create_event_schema(ann: &Value) -> Value {
    json!({
        "name": "create_event",
        "description": "Create a new calendar event via CalDAV PUT.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account": { "type": "string" },
                "calendar_id": { "type": "string", "description": "Optional calendar ID (defaults to primary calendar)." },
                "summary": { "type": "string", "description": "Event title." },
                "start": { "type": "string", "description": "Start time (RFC 3339 or YYYY-MM-DD for all-day)." },
                "end": { "type": "string", "description": "Optional end time (defaults to +1h or +1d)." },
                "location": { "type": "string" },
                "description": { "type": "string" },
                "attendees": { "type": "array", "items": { "type": "string" } }
            },
            "required": ["account", "summary", "start"],
            "additionalProperties": false
        },
        "annotations": ann
    })
}

fn delete_event_schema(ann: &Value) -> Value {
    json!({
        "name": "delete_event",
        "description": "Delete a calendar event by UID via CalDAV DELETE.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account": { "type": "string" },
                "calendar_id": { "type": "string", "description": "Optional calendar ID (defaults to primary calendar)." },
                "uid": { "type": "string", "description": "Event UID from list_events or create_event." }
            },
            "required": ["account", "uid"],
            "additionalProperties": false
        },
        "annotations": ann
    })
}

fn create_contact_schema(ann: &Value) -> Value {
    json!({
        "name": "create_contact",
        "description": "Create a new contact via CardDAV PUT.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account": { "type": "string" },
                "full_name": { "type": "string" },
                "emails": { "type": "array", "items": { "type": "string" } },
                "phones": { "type": "array", "items": { "type": "string" } },
                "organization": { "type": "string" },
                "title": { "type": "string" },
                "note": { "type": "string" }
            },
            "required": ["account", "full_name"],
            "additionalProperties": false
        },
        "annotations": ann
    })
}

fn create_task_schema(ann: &Value) -> Value {
    json!({
        "name": "create_task",
        "description": "Create a new task in Google Tasks or a CalDAV VTODO list.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account": { "type": "string" },
                "list_id": { "type": "string", "description": "Optional task list ID (defaults to first list)." },
                "title": { "type": "string" },
                "notes": { "type": "string" },
                "due": { "type": "string", "description": "Optional due date/time (RFC 3339 or YYYY-MM-DD)." }
            },
            "required": ["account", "title"],
            "additionalProperties": false
        },
        "annotations": ann
    })
}

fn complete_task_schema(ann: &Value) -> Value {
    json!({
        "name": "complete_task",
        "description": "Mark a task completed in Google Tasks or a CalDAV VTODO list.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account": { "type": "string" },
                "list_id": { "type": "string", "description": "Optional task list ID (defaults to first list)." },
                "task_id": { "type": "string", "description": "Task ID from list_tasks or create_task." }
            },
            "required": ["account", "task_id"],
            "additionalProperties": false
        },
        "annotations": ann
    })
}

fn send_email_schema(ann: &Value) -> Value {
    json!({
        "name": "send_email",
        "description": "Send an outbound plain-text email via TLS SMTP (irreversible; requires --allow-send).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account": { "type": "string", "description": "Account ID or email address." },
                "to": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "Recipient email addresses." },
                "cc": { "type": "array", "items": { "type": "string" }, "description": "Optional CC email addresses." },
                "subject": { "type": "string" },
                "body": { "type": "string" },
                "in_reply_to": { "type": "string" }
            },
            "required": ["account", "to", "subject", "body"],
            "additionalProperties": false
        },
        "annotations": ann
    })
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| FolioError::InvalidArgument(format!("missing required string '{key}'")))
}

fn req_body(args: &Value, key: &str) -> Result<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| FolioError::InvalidArgument(format!("missing required string '{key}'")))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn req_str_array(args: &Value, key: &str) -> Result<Vec<String>> {
    let vals = opt_str_array(args, key)?;
    if vals.is_empty() {
        return Err(FolioError::InvalidArgument(format!(
            "missing required non-empty string array '{key}'"
        )));
    }
    Ok(vals)
}

fn opt_str_array(args: &Value, key: &str) -> Result<Vec<String>> {
    let Some(raw) = args.get(key) else {
        return Ok(Vec::new());
    };
    let arr = raw.as_array().ok_or_else(|| {
        FolioError::InvalidArgument(format!("'{key}' must be an array of strings"))
    })?;
    arr.iter()
        .map(|item| {
            item.as_str().map(|s| s.trim().to_string()).ok_or_else(|| {
                FolioError::InvalidArgument(format!("'{key}' elements must be strings"))
            })
        })
        .collect()
}

fn req_u32(args: &Value, key: &str) -> Result<u32> {
    let raw = args
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| FolioError::InvalidArgument(format!("missing required integer '{key}'")))?;
    u32::try_from(raw)
        .map_err(|_| FolioError::InvalidArgument(format!("'{key}' is out of u32 range")))
}
