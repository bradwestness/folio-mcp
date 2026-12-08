//! MCP tool schema definitions (`tools/list`) and read-only PIM tool dispatcher (`tools/call`).

use serde_json::{Value, json};

use crate::accounts::AccountManager;
use crate::caldav;
use crate::carddav;
use crate::config::WritesConfig;
use crate::error::{FolioError, Result};
use crate::mail;
use crate::mail::mime::MailSearchQuery;
use crate::mcp::write_tools::{dispatch_write_tool, is_write_tool, write_tool_definitions};
use crate::tasks;

/// Returns the MCP `tools/list` JSON array for all read-only tools plus any enabled write tools.
#[must_use]
pub fn tool_definitions(writes: &WritesConfig) -> Vec<Value> {
    let ro = read_only_annotations();
    let mut tools = vec![json!({
        "name": "list_accounts",
        "description": "List discovered Mail, Calendar, Contacts, and Tasks accounts (GNOME Online Accounts and manual config) with enabled capabilities. Never returns credentials or tokens.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": false
        },
        "annotations": ro
    })];
    tools.extend(mail_tool_definitions(&ro));
    tools.extend(calendar_tool_definitions(&ro));
    tools.extend(contacts_tool_definitions(&ro));
    tools.extend(tasks_tool_definitions(&ro));
    tools.extend(write_tool_definitions(writes));
    tools
}

/// Dispatches an MCP `tools/call` invocation and returns a serialized JSON payload.
pub async fn dispatch_tool(manager: &AccountManager, name: &str, args: &Value) -> Result<Value> {
    if is_write_tool(name) {
        return dispatch_write_tool(manager, name, args).await;
    }
    match name {
        "list_accounts" => {
            let accounts = manager.list_accounts().await?;
            Ok(json!({ "accounts": accounts }))
        }
        "list_mailboxes" | "search_messages" | "read_message" | "read_thread" => {
            dispatch_mail_tool(manager, name, args).await
        }
        "list_calendars" | "list_events" => dispatch_calendar_tool(manager, name, args).await,
        "search_contacts" | "get_contact" => dispatch_contacts_tool(manager, name, args).await,
        "list_task_lists" | "list_tasks" => dispatch_tasks_tool(manager, name, args).await,
        other => Err(FolioError::InvalidArgument(format!(
            "unknown tool '{other}'"
        ))),
    }
}

async fn dispatch_mail_tool(manager: &AccountManager, name: &str, args: &Value) -> Result<Value> {
    let safety = &manager.config().safety;
    let max_body = safety.effective_max_body_chars();
    let account = req_str(args, "account")?;
    let ep = manager.resolve_imap(account).await?;

    match name {
        "list_mailboxes" => {
            let mailboxes = mail::list_mailboxes(&ep).await?;
            Ok(json!({ "mailboxes": mailboxes }))
        }
        "search_messages" => {
            let query = MailSearchQuery {
                mailbox: opt_str(args, "mailbox").map(ToString::to_string),
                query: opt_str(args, "query").map(ToString::to_string),
                from: opt_str(args, "from").map(ToString::to_string),
                subject: opt_str(args, "subject").map(ToString::to_string),
                since: opt_str(args, "since").map(ToString::to_string),
                unread_only: args
                    .get("unread_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            };
            let limit = safety.clamp_limit(opt_usize(args, "limit"));
            let messages = mail::search_messages(&ep, &query, limit).await?;
            Ok(json!({ "messages": messages }))
        }
        "read_message" => {
            let mailbox = opt_str(args, "mailbox").unwrap_or("INBOX");
            let uid = req_u32(args, "uid")?;
            let message = mail::read_message(&ep, mailbox, uid, max_body).await?;
            Ok(json!({ "message": message }))
        }
        "read_thread" => {
            let mailbox = opt_str(args, "mailbox").unwrap_or("INBOX");
            let thread_id = req_str(args, "thread_id")?;
            let limit = safety.clamp_limit(opt_usize(args, "limit")).min(50);
            let messages = mail::read_thread(&ep, mailbox, thread_id, limit, max_body).await?;
            Ok(json!({ "messages": messages }))
        }
        _ => unreachable!(),
    }
}

async fn dispatch_calendar_tool(
    manager: &AccountManager,
    name: &str,
    args: &Value,
) -> Result<Value> {
    let safety = &manager.config().safety;
    let account = req_str(args, "account")?;
    let ep = manager.resolve_caldav(account).await?;

    match name {
        "list_calendars" => {
            let calendars = caldav::list_calendars(&ep).await?;
            Ok(json!({ "calendars": calendars }))
        }
        "list_events" => {
            let limit = safety.clamp_limit(opt_usize(args, "limit"));
            let events = caldav::list_events(
                &ep,
                opt_str(args, "calendar_id"),
                opt_str(args, "start"),
                opt_str(args, "end"),
                limit,
                safety.effective_max_body_chars(),
            )
            .await?;
            Ok(json!({ "events": events }))
        }
        _ => unreachable!(),
    }
}

async fn dispatch_contacts_tool(
    manager: &AccountManager,
    name: &str,
    args: &Value,
) -> Result<Value> {
    let safety = &manager.config().safety;
    let max_body = safety.effective_max_body_chars();
    let account = req_str(args, "account")?;
    let ep = manager.resolve_carddav(account).await?;

    match name {
        "search_contacts" => {
            let limit = safety.clamp_limit(opt_usize(args, "limit"));
            let contacts =
                carddav::search_contacts(&ep, opt_str(args, "query"), limit, max_body).await?;
            Ok(json!({ "contacts": contacts }))
        }
        "get_contact" => {
            let contact_id = req_str(args, "contact_id")?;
            let contact = carddav::get_contact(&ep, contact_id, max_body).await?;
            Ok(json!({ "contact": contact }))
        }
        _ => unreachable!(),
    }
}

async fn dispatch_tasks_tool(manager: &AccountManager, name: &str, args: &Value) -> Result<Value> {
    let safety = &manager.config().safety;
    let account = req_str(args, "account")?;
    let (ep, is_google) = manager.resolve_tasks(account).await?;

    match name {
        "list_task_lists" => {
            let lists = tasks::list_task_lists(&ep, is_google).await?;
            Ok(json!({ "task_lists": lists }))
        }
        "list_tasks" => {
            let include_completed = args
                .get("include_completed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let limit = safety.clamp_limit(opt_usize(args, "limit"));
            let items = tasks::list_tasks(
                &ep,
                is_google,
                opt_str(args, "list_id"),
                include_completed,
                limit,
                safety.effective_max_body_chars(),
            )
            .await?;
            Ok(json!({ "tasks": items }))
        }
        _ => unreachable!(),
    }
}

fn read_only_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": true
    })
}

fn mail_tool_definitions(ro: &Value) -> Vec<Value> {
    vec![
        json!({
            "name": "list_mailboxes",
            "description": "List IMAP folders/mailboxes (e.g. INBOX, Sent, custom labels) for an account.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Account ID or email address from list_accounts." }
                },
                "required": ["account"],
                "additionalProperties": false
            },
            "annotations": ro
        }),
        json!({
            "name": "search_messages",
            "description": "Search email messages in a mailbox (read-only; never marks messages as read). Supports Gmail X-GM-RAW syntax when available or standard IMAP filters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Account ID or email address from list_accounts." },
                    "mailbox": { "type": "string", "description": "Mailbox name (defaults to INBOX)." },
                    "query": { "type": "string", "description": "Free-text or Gmail search query (e.g. 'newer_than:7d invoice')." },
                    "from": { "type": "string", "description": "Optional sender email or name filter." },
                    "subject": { "type": "string", "description": "Optional subject substring filter." },
                    "since": { "type": "string", "description": "Optional YYYY-MM-DD lower date bound." },
                    "unread_only": { "type": "boolean", "description": "If true, return only unread messages." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum messages to return." }
                },
                "required": ["account"],
                "additionalProperties": false
            },
            "annotations": ro
        }),
        json!({
            "name": "read_message",
            "description": "Read a single email message by UID (strictly read-only; uses IMAP EXAMINE + BODY.PEEK so unread state is preserved).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Account ID or email address from list_accounts." },
                    "mailbox": { "type": "string", "description": "Mailbox name (defaults to INBOX)." },
                    "uid": { "type": "integer", "minimum": 1, "description": "IMAP message UID from search_messages." }
                },
                "required": ["account", "uid"],
                "additionalProperties": false
            },
            "annotations": ro
        }),
        json!({
            "name": "read_thread",
            "description": "Read all messages in a Gmail thread by thread_id (X-GM-THRID) in chronological order (strictly read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Account ID or email address from list_accounts." },
                    "mailbox": { "type": "string", "description": "Mailbox name (defaults to INBOX)." },
                    "thread_id": { "type": "string", "description": "Numeric Gmail thread_id (X-GM-THRID)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50, "description": "Maximum messages from the thread to return." }
                },
                "required": ["account", "thread_id"],
                "additionalProperties": false
            },
            "annotations": ro
        }),
    ]
}

fn calendar_tool_definitions(ro: &Value) -> Vec<Value> {
    vec![
        json!({
            "name": "list_calendars",
            "description": "List available CalDAV calendars for an account.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Account ID or email address from list_accounts." }
                },
                "required": ["account"],
                "additionalProperties": false
            },
            "annotations": ro
        }),
        json!({
            "name": "list_events",
            "description": "List calendar events within a date/time window (defaults to the next 7 days).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Account ID or email address from list_accounts." },
                    "calendar_id": { "type": "string", "description": "Optional calendar ID from list_calendars (defaults to primary calendar)." },
                    "start": { "type": "string", "description": "Window start (RFC 3339 or YYYY-MM-DD; defaults to now UTC)." },
                    "end": { "type": "string", "description": "Window end (RFC 3339 or YYYY-MM-DD; defaults to start + 7 days)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum events to return." }
                },
                "required": ["account"],
                "additionalProperties": false
            },
            "annotations": ro
        }),
    ]
}

fn contacts_tool_definitions(ro: &Value) -> Vec<Value> {
    vec![
        json!({
            "name": "search_contacts",
            "description": "Search CardDAV contacts by name, email, phone, or organization.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Account ID or email address from list_accounts." },
                    "query": { "type": "string", "description": "Optional case-insensitive filter string." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum contacts to return." }
                },
                "required": ["account"],
                "additionalProperties": false
            },
            "annotations": ro
        }),
        json!({
            "name": "get_contact",
            "description": "Fetch full details for a single contact by UID or exact email address.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Account ID or email address from list_accounts." },
                    "contact_id": { "type": "string", "description": "Contact ID (UID) or exact email address." }
                },
                "required": ["account", "contact_id"],
                "additionalProperties": false
            },
            "annotations": ro
        }),
    ]
}

fn tasks_tool_definitions(ro: &Value) -> Vec<Value> {
    vec![
        json!({
            "name": "list_task_lists",
            "description": "List available task / to-do lists (Google Tasks or CalDAV VTODO collections).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Account ID or email address from list_accounts." }
                },
                "required": ["account"],
                "additionalProperties": false
            },
            "annotations": ro
        }),
        json!({
            "name": "list_tasks",
            "description": "List tasks in a task list (Google Tasks or CalDAV VTODO).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Account ID or email address from list_accounts." },
                    "list_id": { "type": "string", "description": "Optional task list ID from list_task_lists (defaults to first list)." },
                    "include_completed": { "type": "boolean", "description": "Include completed tasks (default false)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum tasks to return." }
                },
                "required": ["account"],
                "additionalProperties": false
            },
            "annotations": ro
        }),
    ]
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| FolioError::InvalidArgument(format!("missing required string '{key}'")))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn opt_usize(args: &Value, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
}

fn req_u32(args: &Value, key: &str) -> Result<u32> {
    let raw = args
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| FolioError::InvalidArgument(format!("missing required integer '{key}'")))?;
    u32::try_from(raw)
        .map_err(|_| FolioError::InvalidArgument(format!("'{key}' is out of u32 range")))
}
