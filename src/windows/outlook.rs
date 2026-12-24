//! Asynchronous STA entry points for the read-only Windows Classic Outlook COM backend.
//!
//! Contains zero `unsafe` code; delegates STA thread execution to [`crate::windows::dispatch`]
//! and COM object queries to [`crate::windows::outlook_query`].

use chrono::Utc;

use crate::caldav::resolve_event_query_window;
use crate::error::{FolioError, Result};
use crate::mail::mime::MailSearchQuery;
use crate::model::{
    CalendarEvent, CalendarSummary, ContactRecord, MailboxSummary, MessageDetail, MessageSummary,
    TaskItem, TaskListSummary,
};
use crate::windows::WindowsOutlookStatus;
use crate::windows::dispatch::{
    OUTLOOK_PROG_ID, clsid_from_prog_id, connect_outlook_application, run_on_sta_thread,
};
pub use crate::windows::outlook_query::{
    get_contact_with_app, list_calendars_with_app, list_events_with_app, list_mailboxes_with_app,
    list_task_lists_with_app, list_tasks_with_app, read_message_with_app, read_thread_with_app,
    search_contacts_with_app, search_messages_with_app,
};

/// Non-destructively probes whether Classic Outlook (`Outlook.Application`) is registered
/// via `CLSIDFromProgID` without launching Outlook.
#[must_use]
pub fn probe_outlook_status() -> WindowsOutlookStatus {
    match clsid_from_prog_id(OUTLOOK_PROG_ID) {
        Ok(_) => WindowsOutlookStatus::Available,
        Err(_) => WindowsOutlookStatus::NotInstalled,
    }
}

/// Lists all mail folders in the active Classic Outlook profile.
pub async fn list_mailboxes() -> Result<Vec<MailboxSummary>> {
    run_on_sta_thread("list_mailboxes", || {
        let app = connect_outlook_application()?;
        list_mailboxes_with_app(&app)
    })
    .await
}

/// Searches messages in Classic Outlook mail folders (read-only).
pub async fn search_messages(query: &MailSearchQuery, limit: usize) -> Result<Vec<MessageSummary>> {
    let query = query.clone();
    run_on_sta_thread("search_messages", move || {
        let app = connect_outlook_application()?;
        search_messages_with_app(&app, &query, limit)
    })
    .await
}

/// Reads a single message from Classic Outlook by deterministic `u32` UID.
pub async fn read_message(mailbox: &str, uid: u32, max_body_chars: usize) -> Result<MessageDetail> {
    let mailbox = mailbox.to_string();
    run_on_sta_thread("read_message", move || {
        let app = connect_outlook_application()?;
        read_message_with_app(&app, &mailbox, uid, max_body_chars)
    })
    .await
}

/// Reads an email conversation (`ConversationID`) from Classic Outlook in chronological order.
pub async fn read_thread(
    mailbox: &str,
    thread_id: &str,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<MessageDetail>> {
    let mailbox = mailbox.to_string();
    let thread_id = thread_id.to_string();
    run_on_sta_thread("read_thread", move || {
        let app = connect_outlook_application()?;
        read_thread_with_app(&app, &mailbox, &thread_id, limit, max_body_chars)
    })
    .await
}

/// Lists calendar folders in the active Classic Outlook profile.
pub async fn list_calendars() -> Result<Vec<CalendarSummary>> {
    run_on_sta_thread("list_calendars", || {
        let app = connect_outlook_application()?;
        list_calendars_with_app(&app)
    })
    .await
}

/// Lists calendar events overlapping `[start, end]` with Outlook recurrence expansion enabled.
pub async fn list_events(
    calendar_id: Option<&str>,
    start: Option<&str>,
    end: Option<&str>,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<CalendarEvent>> {
    let (win_start, win_end) = resolve_event_query_window(start, end, Utc::now())?;
    let requested = calendar_id.map(ToString::to_string);
    run_on_sta_thread("list_events", move || {
        let app = connect_outlook_application()?;
        list_events_with_app(
            &app,
            requested.as_deref(),
            win_start,
            win_end,
            limit,
            max_body_chars,
        )
    })
    .await
}

/// Searches contacts across Classic Outlook contact folders.
pub async fn search_contacts(
    query: Option<&str>,
    limit: usize,
    max_note_chars: usize,
) -> Result<Vec<ContactRecord>> {
    let query = query.map(ToString::to_string);
    run_on_sta_thread("search_contacts", move || {
        let app = connect_outlook_application()?;
        search_contacts_with_app(&app, query.as_deref(), limit, max_note_chars)
    })
    .await
}

/// Looks up a single Classic Outlook contact by `EntryID` or exact email address.
pub async fn get_contact(contact_id: &str, max_note_chars: usize) -> Result<ContactRecord> {
    let target = contact_id.trim();
    if target.is_empty() {
        return Err(FolioError::InvalidArgument(
            "contact_id must not be empty".into(),
        ));
    }
    let owned = target.to_string();
    run_on_sta_thread("get_contact", move || {
        let app = connect_outlook_application()?;
        get_contact_with_app(&app, &owned, max_note_chars)
    })
    .await
}

/// Lists task folders in the active Classic Outlook profile.
pub async fn list_task_lists() -> Result<Vec<TaskListSummary>> {
    run_on_sta_thread("list_task_lists", || {
        let app = connect_outlook_application()?;
        list_task_lists_with_app(&app)
    })
    .await
}

/// Lists tasks from Classic Outlook task folders (optionally scoped to `olk:<id>`).
pub async fn list_tasks(
    list_id: Option<&str>,
    include_completed: bool,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<TaskItem>> {
    let requested = list_id.map(ToString::to_string);
    run_on_sta_thread("list_tasks", move || {
        let app = connect_outlook_application()?;
        list_tasks_with_app(
            &app,
            requested.as_deref(),
            include_completed,
            limit,
            max_body_chars,
        )
    })
    .await
}
