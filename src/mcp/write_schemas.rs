//! MCP JSON Schema definitions for opt-in write tools.

use serde_json::{Value, json};

use crate::config::WritesConfig;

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
        "description": "Perform a reversible triage action on an email (mark_read, mark_unread, star, unstar, archive, or add_label). Archiving removes the message from INBOX while preserving custom Gmail labels and marks it read by default (set mark_read=false to keep unread).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account": { "type": "string", "description": "Account ID or email address." },
                "mailbox": { "type": "string", "description": "Mailbox containing the message (default INBOX)." },
                "uid": { "type": "integer", "minimum": 1, "description": "IMAP UID from search_messages." },
                "action": { "type": "string", "enum": ["mark_read", "mark_unread", "star", "unstar", "archive", "add_label"] },
                "label": { "type": "string", "description": "Label or folder name (required when action is 'add_label')." },
                "mark_read": { "type": "boolean", "description": "When action is 'archive', also mark the message as read (default true)." }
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
