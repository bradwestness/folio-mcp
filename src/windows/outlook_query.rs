//! Synchronous Outlook Object Model COM query routines built on [`DispObject`].
//!
//! Directly testable against an in-process mock Win32 COM `IDispatch` server in Windows
//! integration tests without requiring Microsoft Outlook to be installed.

use chrono::{DateTime, Utc};
use windows::Win32::System::Variant::VARIANT;

use crate::config::HARD_MAX_RESULTS;
use crate::error::{FolioError, Result};
use crate::mail::mime::MailSearchQuery;
use crate::model::{
    CalendarEvent, CalendarSummary, ContactRecord, MailboxSummary, MessageDetail, MessageSummary,
    TaskItem, TaskListSummary,
};
use crate::windows::dispatch::DispObject;
use crate::windows::normalize_calendar::{
    normalize_calendars, normalize_events, resolve_olk_target_id,
};
use crate::windows::normalize_contacts_tasks::{
    RawOlkContact, find_olk_contact_exact, normalize_contacts_search, normalize_task_lists,
    normalize_tasks,
};
use crate::windows::normalize_mail::{
    RawOlkMessage, conversation_id_matches, global_entry_id_cache, normalize_mailboxes,
    normalize_message_detail, normalize_messages_search, normalize_thread_messages,
};
use crate::windows::outlook_extract::{
    DiscoveredFolder, OL_CLASS_MAIL, OL_FOLDER_CALENDAR, OL_FOLDER_CONTACTS, OL_FOLDER_INBOX,
    OL_FOLDER_TASKS, OL_ITEM_TYPE_APPOINTMENT, OL_ITEM_TYPE_CONTACT, OL_ITEM_TYPE_MAIL,
    OL_ITEM_TYPE_TASK, collect_folders_by_type, extract_raw_contact, extract_raw_event,
    extract_raw_message, extract_raw_task, to_raw_calendars, to_raw_mail_folders,
    to_raw_task_lists,
};
use crate::windows::{
    MAX_OUTLOOK_CONTACT_SCAN, MAX_OUTLOOK_CONTACTS, MAX_OUTLOOK_EVENT_SCAN, MAX_OUTLOOK_EVENTS,
    MAX_OUTLOOK_MESSAGES, MAX_OUTLOOK_TASK_SCAN, bounded_outlook_scan_cap, entry_id_to_uid,
    format_outlook_restrict_window,
};

/// Stops scanning a COM `Items` collection after this many consecutive `Item(idx)` errors
/// (guards against Outlook returning `Count == i32::MAX` when `IncludeRecurrences = true`).
const MAX_CONSECUTIVE_ITEM_ERRORS: usize = 16;

/// Lists mail folders using an already-connected `Outlook.Application` [`DispObject`].
pub fn list_mailboxes_with_app(app: &DispObject) -> Result<Vec<MailboxSummary>> {
    let ns = mapi_namespace(app)?;
    let folders = discover_mail_folders(&ns)?;
    Ok(normalize_mailboxes(to_raw_mail_folders(&folders)))
}

/// Searches messages using an already-connected `Outlook.Application` [`DispObject`].
pub fn search_messages_with_app(
    app: &DispObject,
    query: &MailSearchQuery,
    limit: usize,
) -> Result<Vec<MessageSummary>> {
    let ns = mapi_namespace(app)?;
    let folder = resolve_mail_folder(&ns, query.mailbox.as_deref())?;
    let raw = scan_mail_folder(&folder.folder, &folder.path)?;
    for msg in &raw {
        let uid = entry_id_to_uid(msg.entry_id.trim());
        global_entry_id_cache().insert(&folder.path, uid, msg.entry_id.clone());
    }
    normalize_messages_search(raw, query, limit)
}

/// Reads a message by deterministic `uid` using an already-connected `Outlook.Application`.
pub fn read_message_with_app(
    app: &DispObject,
    mailbox: &str,
    uid: u32,
    max_body_chars: usize,
) -> Result<MessageDetail> {
    let ns = mapi_namespace(app)?;
    let target_mb = if mailbox.trim().is_empty() {
        "INBOX"
    } else {
        mailbox.trim()
    };

    if let Some(cached_id) = global_entry_id_cache().get(target_mb, uid)
        && let Ok(item) = ns.call_dispatch("GetItemFromID", vec![VARIANT::from(cached_id.as_str())])
        && let Some(raw) = extract_raw_message(&item, target_mb, true)
    {
        return Ok(normalize_message_detail(&raw, max_body_chars));
    }

    let folder = resolve_mail_folder(&ns, Some(target_mb))?;
    let items = folder.folder.get_dispatch("Items")?;
    let count = items.get_i32("Count").unwrap_or(0);
    let cap = bounded_outlook_scan_cap(count, MAX_OUTLOOK_MESSAGES, 0);
    let mut consecutive_errors = 0usize;
    for idx in 1..=cap {
        let Ok(item) = items.call_dispatch("Item", vec![VARIANT::from(idx)]) else {
            consecutive_errors += 1;
            if consecutive_errors >= MAX_CONSECUTIVE_ITEM_ERRORS {
                break;
            }
            continue;
        };
        consecutive_errors = 0;
        let Some(entry_id) = item.get_string("EntryID") else {
            continue;
        };
        if entry_id_to_uid(entry_id.trim()) == uid
            && let Some(raw) = extract_raw_message(&item, &folder.path, true)
        {
            global_entry_id_cache().insert(&folder.path, uid, entry_id);
            return Ok(normalize_message_detail(&raw, max_body_chars));
        }
    }

    Err(FolioError::InvalidArgument(format!(
        "Outlook message UID {uid} not found in mailbox '{target_mb}'"
    )))
}

/// Reads a conversation thread by `ConversationID` using an already-connected `Outlook.Application`.
pub fn read_thread_with_app(
    app: &DispObject,
    mailbox: &str,
    thread_id: &str,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<MessageDetail>> {
    let target_thread = thread_id.trim();
    if target_thread.is_empty() || target_thread.chars().any(char::is_control) {
        return Err(FolioError::InvalidArgument(
            "thread_id must be a non-empty string without control characters".into(),
        ));
    }
    let effective_limit = limit.min(HARD_MAX_RESULTS);
    if effective_limit == 0 {
        return Ok(Vec::new());
    }
    let ns = mapi_namespace(app)?;
    let target_mb = (!mailbox.trim().is_empty()).then_some(mailbox.trim());
    let folder = resolve_mail_folder(&ns, target_mb)?;
    let raw = scan_thread_folder(&folder.folder, &folder.path, target_thread, effective_limit)?;
    Ok(normalize_thread_messages(
        raw,
        target_thread,
        effective_limit,
        max_body_chars,
    ))
}

/// Lists calendar folders using an already-connected `Outlook.Application` [`DispObject`].
pub fn list_calendars_with_app(app: &DispObject) -> Result<Vec<CalendarSummary>> {
    let ns = mapi_namespace(app)?;
    let folders = discover_typed_folders(&ns, OL_ITEM_TYPE_APPOINTMENT, OL_FOLDER_CALENDAR)?;
    Ok(normalize_calendars(to_raw_calendars(&folders)))
}

/// Lists calendar events using an already-connected `Outlook.Application` [`DispObject`].
pub fn list_events_with_app(
    app: &DispObject,
    calendar_id: Option<&str>,
    win_start: DateTime<Utc>,
    win_end: DateTime<Utc>,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<CalendarEvent>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let ns = mapi_namespace(app)?;
    let folders = discover_typed_folders(&ns, OL_ITEM_TYPE_APPOINTMENT, OL_FOLDER_CALENDAR)?;
    let ids: Vec<String> = folders.iter().map(|f| f.entry_id.clone()).collect();
    let target = resolve_olk_target_id(&ids, calendar_id)?;

    let filter = format_outlook_restrict_window(win_start, win_end);
    let mut raw_events = Vec::new();
    let mut scanned = 0usize;
    for cal in &folders {
        if let Some(t) = target
            && cal.entry_id != t
        {
            continue;
        }
        if raw_events.len() >= MAX_OUTLOOK_EVENTS || scanned >= MAX_OUTLOOK_EVENT_SCAN {
            break;
        }
        let Ok(items) = cal.folder.get_dispatch("Items") else {
            continue;
        };
        // Per Outlook Object Model docs, `Sort("[Start]")` must run before `IncludeRecurrences = true`.
        if items.call("Sort", vec![VARIANT::from("[Start]")]).is_ok() {
            let _ = items.put_prop("IncludeRecurrences", VARIANT::from(true));
        }
        let restricted = items.call_dispatch("Restrict", vec![VARIANT::from(filter.as_str())])?;
        scan_collection_items(
            &restricted,
            MAX_OUTLOOK_EVENTS,
            MAX_OUTLOOK_EVENT_SCAN,
            &mut scanned,
            &mut raw_events,
            |item| extract_raw_event(item, &cal.entry_id),
        );
    }

    Ok(normalize_events(
        raw_events,
        win_start,
        win_end,
        limit,
        max_body_chars,
    ))
}

/// Searches contacts using an already-connected `Outlook.Application` [`DispObject`].
pub fn search_contacts_with_app(
    app: &DispObject,
    query: Option<&str>,
    limit: usize,
    max_note_chars: usize,
) -> Result<Vec<ContactRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let ns = mapi_namespace(app)?;
    let raw = collect_all_contacts(&ns)?;
    Ok(normalize_contacts_search(raw, query, limit, max_note_chars))
}

/// Gets a single contact using an already-connected `Outlook.Application` [`DispObject`].
pub fn get_contact_with_app(
    app: &DispObject,
    contact_id: &str,
    max_note_chars: usize,
) -> Result<ContactRecord> {
    let ns = mapi_namespace(app)?;
    let raw = collect_all_contacts(&ns)?;
    find_olk_contact_exact(raw, contact_id, max_note_chars)
        .ok_or_else(|| FolioError::InvalidArgument(format!("contact '{contact_id}' not found")))
}

/// Lists task folders using an already-connected `Outlook.Application` [`DispObject`].
pub fn list_task_lists_with_app(app: &DispObject) -> Result<Vec<TaskListSummary>> {
    let ns = mapi_namespace(app)?;
    let folders = discover_typed_folders(&ns, OL_ITEM_TYPE_TASK, OL_FOLDER_TASKS)?;
    Ok(normalize_task_lists(to_raw_task_lists(&folders)))
}

/// Lists tasks using an already-connected `Outlook.Application` [`DispObject`].
pub fn list_tasks_with_app(
    app: &DispObject,
    list_id: Option<&str>,
    include_completed: bool,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<TaskItem>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let ns = mapi_namespace(app)?;
    let folders = discover_typed_folders(&ns, OL_ITEM_TYPE_TASK, OL_FOLDER_TASKS)?;
    let ids: Vec<String> = folders.iter().map(|f| f.entry_id.clone()).collect();
    let target = resolve_olk_target_id(&ids, list_id)?;

    let mut raw_tasks = Vec::new();
    let mut scanned = 0usize;
    for list in &folders {
        if let Some(t) = target
            && list.entry_id != t
        {
            continue;
        }
        if raw_tasks.len() >= MAX_OUTLOOK_TASK_SCAN || scanned >= MAX_OUTLOOK_TASK_SCAN {
            break;
        }
        let Ok(items) = list.folder.get_dispatch("Items") else {
            continue;
        };
        scan_collection_items(
            &items,
            MAX_OUTLOOK_TASK_SCAN,
            MAX_OUTLOOK_TASK_SCAN,
            &mut scanned,
            &mut raw_tasks,
            |item| extract_raw_task(item, &list.entry_id),
        );
    }

    Ok(normalize_tasks(
        raw_tasks,
        include_completed,
        limit,
        max_body_chars,
    ))
}

fn mapi_namespace(app: &DispObject) -> Result<DispObject> {
    app.call_dispatch("GetNamespace", vec![VARIANT::from("MAPI")])
}

fn discover_mail_folders(ns: &DispObject) -> Result<Vec<DiscoveredFolder>> {
    discover_typed_folders(ns, OL_ITEM_TYPE_MAIL, OL_FOLDER_INBOX)
}

fn discover_typed_folders(
    ns: &DispObject,
    item_type: i32,
    default_folder_const: i32,
) -> Result<Vec<DiscoveredFolder>> {
    let mut folders = collect_folders_by_type(ns, item_type)?;
    if folders.is_empty()
        && let Ok(def) = ns.call_dispatch(
            "GetDefaultFolder",
            vec![VARIANT::from(default_folder_const)],
        )
        && let Some(entry_id) = def.get_string("EntryID")
        && !entry_id.trim().is_empty()
    {
        let name = def.get_string("Name").unwrap_or_else(|| "Default".into());
        folders.push(DiscoveredFolder {
            entry_id,
            name: name.clone(),
            path: name,
            store_name: None,
            folder: def,
        });
    }
    Ok(folders)
}

fn resolve_mail_folder(ns: &DispObject, requested: Option<&str>) -> Result<DiscoveredFolder> {
    let target = requested
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("INBOX");

    if target.eq_ignore_ascii_case("INBOX")
        && let Ok(inbox) =
            ns.call_dispatch("GetDefaultFolder", vec![VARIANT::from(OL_FOLDER_INBOX)])
        && let Some(entry_id) = inbox.get_string("EntryID")
    {
        let name = inbox.get_string("Name").unwrap_or_else(|| "Inbox".into());
        return Ok(DiscoveredFolder {
            entry_id,
            name: name.clone(),
            path: name,
            store_name: None,
            folder: inbox,
        });
    }

    let folders = discover_mail_folders(ns)?;
    folders
        .into_iter()
        .find(|f| f.path.eq_ignore_ascii_case(target) || f.name.eq_ignore_ascii_case(target))
        .ok_or_else(|| FolioError::InvalidArgument(format!("Outlook mailbox '{target}' not found")))
}

fn scan_mail_folder(folder: &DispObject, mailbox_path: &str) -> Result<Vec<RawOlkMessage>> {
    let items = folder.get_dispatch("Items")?;
    let _ = items.call(
        "Sort",
        vec![VARIANT::from("[ReceivedTime]"), VARIANT::from(true)],
    );
    let mut raw = Vec::new();
    let mut scanned = 0usize;
    scan_collection_items(
        &items,
        MAX_OUTLOOK_MESSAGES,
        MAX_OUTLOOK_MESSAGES,
        &mut scanned,
        &mut raw,
        |item| extract_raw_message(item, mailbox_path, false),
    );
    Ok(raw)
}

fn scan_thread_folder(
    folder: &DispObject,
    mailbox_path: &str,
    target_thread: &str,
    max_matches: usize,
) -> Result<Vec<RawOlkMessage>> {
    let items = folder.get_dispatch("Items")?;
    let _ = items.call(
        "Sort",
        vec![VARIANT::from("[ReceivedTime]"), VARIANT::from(true)],
    );
    let mut raw = Vec::new();
    let mut scanned = 0usize;
    scan_collection_items(
        &items,
        max_matches,
        MAX_OUTLOOK_MESSAGES,
        &mut scanned,
        &mut raw,
        |item| {
            if item.get_i32("Class") != Some(OL_CLASS_MAIL) {
                return None;
            }
            let cid = item.get_string("ConversationID");
            if !conversation_id_matches(cid.as_deref(), target_thread) {
                return None;
            }
            extract_raw_message(item, mailbox_path, true)
        },
    );
    Ok(raw)
}

fn collect_all_contacts(ns: &DispObject) -> Result<Vec<RawOlkContact>> {
    let folders = discover_typed_folders(ns, OL_ITEM_TYPE_CONTACT, OL_FOLDER_CONTACTS)?;
    let mut raw = Vec::new();
    let mut scanned = 0usize;
    for folder in &folders {
        if raw.len() >= MAX_OUTLOOK_CONTACTS || scanned >= MAX_OUTLOOK_CONTACT_SCAN {
            break;
        }
        let Ok(items) = folder.folder.get_dispatch("Items") else {
            continue;
        };
        scan_collection_items(
            &items,
            MAX_OUTLOOK_CONTACTS,
            MAX_OUTLOOK_CONTACT_SCAN,
            &mut scanned,
            &mut raw,
            extract_raw_contact,
        );
    }
    Ok(raw)
}

fn scan_collection_items<T, F>(
    items: &DispObject,
    max_items: usize,
    max_scan: usize,
    scanned: &mut usize,
    out: &mut Vec<T>,
    mut extract: F,
) where
    F: FnMut(&DispObject) -> Option<T>,
{
    let count = items.get_i32("Count").unwrap_or(0);
    let cap = bounded_outlook_scan_cap(count, max_scan, *scanned);
    let mut consecutive_errors = 0usize;
    for idx in 1..=cap {
        if out.len() >= max_items {
            break;
        }
        *scanned += 1;
        let Ok(item) = items.call_dispatch("Item", vec![VARIANT::from(idx)]) else {
            consecutive_errors += 1;
            if consecutive_errors >= MAX_CONSECUTIVE_ITEM_ERRORS {
                break;
            }
            continue;
        };
        consecutive_errors = 0;
        if let Some(record) = extract(&item) {
            out.push(record);
        }
    }
}
