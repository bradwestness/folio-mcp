//! Opt-in MCP write tool definitions and policy-enforced dispatcher.
//!
//! Write tools are omitted from `tools/list` unless explicitly enabled in [`crate::config::WritesConfig`],
//! and every write call re-verifies the corresponding scope and strictly validates arguments at runtime.

use serde_json::{Value, json};

use crate::accounts::AccountManager;
use crate::caldav::write::{self as caldav_write, NewCalendarEvent};
use crate::carddav::write::{self as carddav_write, NewContact};
use crate::eds::sexp::has_eds_calendar_id_prefix;
use crate::error::{FolioError, Result};
use crate::macos::has_ek_id_prefix;
use crate::mail::smtp;
use crate::mail::write::{
    self as mail_write, MAX_OUTBOUND_BODY_BYTES, MailTriageAction, OutboundEmail,
};
use crate::mcp::args::{
    MAX_ACCOUNT_ARG_BYTES, MAX_CALENDAR_ID_ARG_BYTES, MAX_DATE_ARG_BYTES, MAX_IDENTIFIER_ARG_BYTES,
    MAX_QUERY_ARG_BYTES, expect_object, opt_bool_opt, opt_str, reject_unknown_keys,
    req_nonzero_u32, req_str,
};
pub use crate::mcp::write_schemas::write_tool_definitions;
use crate::tasks::write::{self as tasks_write, NewTask};
use crate::windows::has_olk_id_prefix;

/// Maximum byte length for free-form write text fields (`description`, `note`, `notes`).
const MAX_WRITE_TEXT_ARG_BYTES: usize = 64 * 1024;
/// Maximum number of elements accepted in a write tool string array (`to`, `cc`, `attendees`, etc.).
const MAX_WRITE_ARRAY_ITEMS: usize = 128;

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

/// Dispatches an opt-in write tool after verifying its scope is enabled in [`crate::config::WritesConfig`].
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
    reject_unknown_keys(
        args,
        &[
            "account",
            "to",
            "cc",
            "subject",
            "body",
            "in_reply_to",
            "drafts_mailbox",
        ],
    )?;
    let account = req_str(args, "account", MAX_ACCOUNT_ARG_BYTES)?;
    let to = req_str_array(args, "to", MAX_QUERY_ARG_BYTES)?;
    let cc = opt_str_array(args, "cc", MAX_QUERY_ARG_BYTES)?;
    let subject = req_str(args, "subject", MAX_QUERY_ARG_BYTES)?.to_string();
    let body = req_body(args, "body")?;
    let in_reply_to = opt_str(args, "in_reply_to", MAX_QUERY_ARG_BYTES)?.map(ToString::to_string);
    let drafts_mailbox = opt_str(args, "drafts_mailbox", MAX_QUERY_ARG_BYTES)?;

    let from = manager.resolve_account_email(account).await?;
    let email = OutboundEmail {
        from,
        to,
        cc,
        subject,
        body,
        in_reply_to,
    };
    let ep = manager.resolve_imap(account).await?;
    let (mailbox, message_id) = mail_write::create_draft(&ep, &email, drafts_mailbox).await?;
    Ok(json!({
        "status": "draft_created",
        "mailbox": mailbox,
        "message_id": message_id
    }))
}

async fn handle_triage_message(manager: &AccountManager, args: &Value) -> Result<Value> {
    reject_unknown_keys(
        args,
        &["account", "mailbox", "uid", "action", "label", "mark_read"],
    )?;
    let account = req_str(args, "account", MAX_ACCOUNT_ARG_BYTES)?;
    let mailbox = opt_str(args, "mailbox", MAX_QUERY_ARG_BYTES)?.unwrap_or("INBOX");
    let uid = req_nonzero_u32(args, "uid")?;
    let action_name = req_str(args, "action", MAX_IDENTIFIER_ARG_BYTES)?;
    let label = opt_str(args, "label", MAX_QUERY_ARG_BYTES)?;
    let mark_read = opt_bool_opt(args, "mark_read")?;
    if mark_read.is_some() && action_name != "archive" {
        return Err(FolioError::InvalidArgument(
            "'mark_read' is only supported when action is 'archive'".into(),
        ));
    }
    let action = match action_name {
        "mark_read" => MailTriageAction::MarkRead,
        "mark_unread" => MailTriageAction::MarkUnread,
        "star" => MailTriageAction::Star,
        "unstar" => MailTriageAction::Unstar,
        "archive" => MailTriageAction::Archive {
            mark_read: mark_read.unwrap_or(true),
        },
        "add_label" => {
            let lbl = label.ok_or_else(|| {
                FolioError::InvalidArgument("missing required string 'label'".into())
            })?;
            MailTriageAction::AddLabel(lbl.to_string())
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
    reject_unknown_keys(
        args,
        &[
            "account",
            "calendar_id",
            "summary",
            "start",
            "end",
            "location",
            "description",
            "attendees",
        ],
    )?;
    let account = req_str(args, "account", MAX_ACCOUNT_ARG_BYTES)?;
    let calendar_id =
        opt_str(args, "calendar_id", MAX_CALENDAR_ID_ARG_BYTES)?.map(ToString::to_string);
    reject_eds_write_calendar_id(calendar_id.as_deref())?;
    let input = NewCalendarEvent {
        calendar_id,
        summary: req_str(args, "summary", MAX_QUERY_ARG_BYTES)?.to_string(),
        start: req_str(args, "start", MAX_DATE_ARG_BYTES)?.to_string(),
        end: opt_str(args, "end", MAX_DATE_ARG_BYTES)?.map(ToString::to_string),
        location: opt_str(args, "location", MAX_QUERY_ARG_BYTES)?.map(ToString::to_string),
        description: opt_str(args, "description", MAX_WRITE_TEXT_ARG_BYTES)?
            .map(ToString::to_string),
        attendees: opt_str_array(args, "attendees", MAX_QUERY_ARG_BYTES)?,
    };
    let ep = manager.resolve_caldav(account).await?;
    let event = caldav_write::create_event(&ep, &input).await?;
    Ok(json!({ "event": event }))
}

async fn handle_delete_event(manager: &AccountManager, args: &Value) -> Result<Value> {
    reject_unknown_keys(args, &["account", "calendar_id", "uid"])?;
    let account = req_str(args, "account", MAX_ACCOUNT_ARG_BYTES)?;
    let uid = req_str(args, "uid", MAX_IDENTIFIER_ARG_BYTES)?;
    let calendar_id = opt_str(args, "calendar_id", MAX_CALENDAR_ID_ARG_BYTES)?;
    reject_eds_write_calendar_id(calendar_id)?;
    let ep = manager.resolve_caldav(account).await?;
    let deleted_uid = caldav_write::delete_event(&ep, calendar_id, uid).await?;
    Ok(json!({ "status": "deleted", "uid": deleted_uid }))
}

fn reject_eds_write_calendar_id(calendar_id: Option<&str>) -> Result<()> {
    if calendar_id.is_some_and(has_eds_calendar_id_prefix) {
        return Err(FolioError::InvalidArgument(
            "calendar writes require a CalDAV calendar URL (or omit calendar_id for the primary calendar); 'eds:' IDs are read-only local cache identifiers"
                .into(),
        ));
    }
    if calendar_id.is_some_and(has_ek_id_prefix) {
        return Err(FolioError::InvalidArgument(
            "calendar writes require a CalDAV calendar URL (or omit calendar_id for the primary calendar); 'ek:' IDs are read-only macOS EventKit identifiers"
                .into(),
        ));
    }
    if calendar_id.is_some_and(has_olk_id_prefix) {
        return Err(FolioError::InvalidArgument(
            "calendar writes require a CalDAV calendar URL (or omit calendar_id for the primary calendar); 'olk:' IDs are read-only Windows Outlook identifiers"
                .into(),
        ));
    }
    Ok(())
}

fn reject_ek_write_list_id(list_id: Option<&str>) -> Result<()> {
    if list_id.is_some_and(has_ek_id_prefix) {
        return Err(FolioError::InvalidArgument(
            "task writes require a Google Tasks or CalDAV list ID; 'ek:' IDs are read-only macOS EventKit identifiers"
                .into(),
        ));
    }
    if list_id.is_some_and(has_olk_id_prefix) {
        return Err(FolioError::InvalidArgument(
            "task writes require a Google Tasks or CalDAV list ID; 'olk:' IDs are read-only Windows Outlook identifiers"
                .into(),
        ));
    }
    Ok(())
}

async fn handle_create_contact(manager: &AccountManager, args: &Value) -> Result<Value> {
    reject_unknown_keys(
        args,
        &[
            "account",
            "full_name",
            "emails",
            "phones",
            "organization",
            "title",
            "note",
        ],
    )?;
    let account = req_str(args, "account", MAX_ACCOUNT_ARG_BYTES)?;
    let input = NewContact {
        full_name: req_str(args, "full_name", MAX_QUERY_ARG_BYTES)?.to_string(),
        emails: opt_str_array(args, "emails", MAX_QUERY_ARG_BYTES)?,
        phones: opt_str_array(args, "phones", MAX_QUERY_ARG_BYTES)?,
        organization: opt_str(args, "organization", MAX_QUERY_ARG_BYTES)?.map(ToString::to_string),
        title: opt_str(args, "title", MAX_QUERY_ARG_BYTES)?.map(ToString::to_string),
        note: opt_str(args, "note", MAX_WRITE_TEXT_ARG_BYTES)?.map(ToString::to_string),
    };
    let ep = manager.resolve_carddav(account).await?;
    let contact = carddav_write::create_contact(&ep, &input).await?;
    Ok(json!({ "contact": contact }))
}

async fn handle_create_task(manager: &AccountManager, args: &Value) -> Result<Value> {
    reject_unknown_keys(args, &["account", "list_id", "title", "notes", "due"])?;
    let account = req_str(args, "account", MAX_ACCOUNT_ARG_BYTES)?;
    let list_id = opt_str(args, "list_id", MAX_CALENDAR_ID_ARG_BYTES)?.map(ToString::to_string);
    reject_ek_write_list_id(list_id.as_deref())?;
    let input = NewTask {
        list_id,
        title: req_str(args, "title", MAX_QUERY_ARG_BYTES)?.to_string(),
        notes: opt_str(args, "notes", MAX_WRITE_TEXT_ARG_BYTES)?.map(ToString::to_string),
        due: opt_str(args, "due", MAX_DATE_ARG_BYTES)?.map(ToString::to_string),
    };
    let (ep, is_google) = manager.resolve_tasks(account).await?;
    let task = tasks_write::create_task(&ep, is_google, &input).await?;
    Ok(json!({ "task": task }))
}

async fn handle_complete_task(manager: &AccountManager, args: &Value) -> Result<Value> {
    reject_unknown_keys(args, &["account", "list_id", "task_id"])?;
    let account = req_str(args, "account", MAX_ACCOUNT_ARG_BYTES)?;
    let list_id = opt_str(args, "list_id", MAX_CALENDAR_ID_ARG_BYTES)?;
    reject_ek_write_list_id(list_id)?;
    let task_id = req_str(args, "task_id", MAX_IDENTIFIER_ARG_BYTES)?;
    let (ep, is_google) = manager.resolve_tasks(account).await?;
    let task = tasks_write::complete_task(&ep, is_google, list_id, task_id).await?;
    Ok(json!({ "task": task }))
}

async fn handle_send_email(manager: &AccountManager, args: &Value) -> Result<Value> {
    reject_unknown_keys(
        args,
        &["account", "to", "cc", "subject", "body", "in_reply_to"],
    )?;
    let account = req_str(args, "account", MAX_ACCOUNT_ARG_BYTES)?;
    let to = req_str_array(args, "to", MAX_QUERY_ARG_BYTES)?;
    let cc = opt_str_array(args, "cc", MAX_QUERY_ARG_BYTES)?;
    let subject = req_str(args, "subject", MAX_QUERY_ARG_BYTES)?.to_string();
    let body = req_body(args, "body")?;
    let in_reply_to = opt_str(args, "in_reply_to", MAX_QUERY_ARG_BYTES)?.map(ToString::to_string);

    let ep = manager.resolve_smtp(account).await?;
    let email = OutboundEmail {
        from: ep.from_address.clone(),
        to,
        cc,
        subject,
        body,
        in_reply_to,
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

fn req_body(args: &Value, key: &str) -> Result<String> {
    let Some(raw) = expect_object(args)?.get(key) else {
        return Err(FolioError::InvalidArgument(format!(
            "missing required string '{key}'"
        )));
    };
    let Some(s) = raw.as_str() else {
        return Err(FolioError::InvalidArgument(format!(
            "'{key}' must be a string"
        )));
    };
    if s.len() > MAX_OUTBOUND_BODY_BYTES {
        return Err(FolioError::InvalidArgument(format!(
            "'{key}' exceeds maximum length of {MAX_OUTBOUND_BODY_BYTES} bytes"
        )));
    }
    Ok(s.to_string())
}

fn req_str_array(args: &Value, key: &str, max_item_bytes: usize) -> Result<Vec<String>> {
    match expect_object(args)?.get(key) {
        None | Some(Value::Null) => {
            return Err(FolioError::InvalidArgument(format!(
                "missing required non-empty string array '{key}'"
            )));
        }
        Some(_) => {}
    }
    let vals = opt_str_array(args, key, max_item_bytes)?;
    if vals.is_empty() {
        return Err(FolioError::InvalidArgument(format!(
            "missing required non-empty string array '{key}'"
        )));
    }
    Ok(vals)
}

fn opt_str_array(args: &Value, key: &str, max_item_bytes: usize) -> Result<Vec<String>> {
    let arr = match expect_object(args)?.get(key) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(arr)) => arr,
        Some(_) => {
            return Err(FolioError::InvalidArgument(format!(
                "'{key}' must be an array of strings"
            )));
        }
    };
    if arr.len() > MAX_WRITE_ARRAY_ITEMS {
        return Err(FolioError::InvalidArgument(format!(
            "'{key}' exceeds maximum of {MAX_WRITE_ARRAY_ITEMS} items"
        )));
    }
    arr.iter()
        .map(|item| {
            let Some(s) = item.as_str() else {
                return Err(FolioError::InvalidArgument(format!(
                    "'{key}' elements must be strings"
                )));
            };
            if s.len() > max_item_bytes {
                return Err(FolioError::InvalidArgument(format!(
                    "'{key}' element exceeds maximum length of {max_item_bytes} bytes"
                )));
            }
            Ok(s.trim().to_string())
        })
        .collect()
}
