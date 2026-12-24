//! Safe Outlook Object Model property extractors built on [`DispObject`].
//!
//! Contains zero `unsafe` code; translates Outlook COM `MAPIFolder`, `MailItem`,
//! `AppointmentItem`, `ContactItem`, and `TaskItem` objects into cross-platform raw records.

use windows::Win32::System::Variant::VARIANT;

use crate::error::Result;
use crate::windows::dispatch::DispObject;
use crate::windows::normalize_calendar::{RawOlkCalendar, RawOlkEvent};
use crate::windows::normalize_contacts_tasks::{RawOlkContact, RawOlkTask, RawOlkTaskList};
use crate::windows::normalize_mail::{RawOlkAttachment, RawOlkFolder, RawOlkMessage};
use crate::windows::{
    FolderWalkChild, FolderWalkLimits, FolderWalkRoot, MAX_OUTLOOK_ROOT_STORES,
    bounded_outlook_scan_cap, ole_date_to_naive, ole_date_to_utc, ole_local_date_to_utc,
    walk_outlook_folders_bfs,
};

/// Outlook `OlDefaultFolders` constants.
pub const OL_FOLDER_CALENDAR: i32 = 9;
pub const OL_FOLDER_CONTACTS: i32 = 10;
pub const OL_FOLDER_INBOX: i32 = 6;
pub const OL_FOLDER_TASKS: i32 = 13;

/// Outlook `OlItemType` constants (`DefaultItemType` on `MAPIFolder`).
pub const OL_ITEM_TYPE_MAIL: i32 = 0;
pub const OL_ITEM_TYPE_APPOINTMENT: i32 = 1;
pub const OL_ITEM_TYPE_CONTACT: i32 = 2;
pub const OL_ITEM_TYPE_TASK: i32 = 3;

/// Outlook `OlObjectClass` constants (`Class` on individual items).
pub const OL_CLASS_MAIL: i32 = 43;
pub const OL_CLASS_APPOINTMENT: i32 = 26;
pub const OL_CLASS_CONTACT: i32 = 40;
pub const OL_CLASS_TASK: i32 = 48;

/// Stops probing subfolders of a single parent after this many consecutive COM `Item(idx)` errors.
const MAX_CONSECUTIVE_FOLDER_ERRORS: usize = 16;

/// Collected folder handle paired with its normalized display path and owning store name.
pub struct DiscoveredFolder {
    /// Folder `EntryID`.
    pub entry_id: String,
    /// Display name.
    pub name: String,
    /// Hierarchical path (`INBOX`, `Archive/2026`, etc.).
    pub path: String,
    /// Owning top-level store display name.
    pub store_name: Option<String>,
    /// Underlying Outlook `MAPIFolder` dispatch handle.
    pub folder: DispObject,
}

/// Collects Outlook folders matching `target_item_type` (`DefaultItemType`) via a bounded
/// breadth-first walk with `EntryID` cycle detection and a total visited-folder budget.
pub fn collect_folders_by_type(
    namespace: &DispObject,
    target_item_type: i32,
) -> Result<Vec<DiscoveredFolder>> {
    let Ok(roots_coll) = namespace.get_dispatch("Folders") else {
        return Ok(Vec::new());
    };
    let root_count = roots_coll.get_i32("Count").unwrap_or(0);
    let root_cap = bounded_outlook_scan_cap(root_count, MAX_OUTLOOK_ROOT_STORES, 0);
    let mut roots = Vec::new();
    for idx in 1..=root_cap {
        let Ok(store_folder) = roots_coll.call_dispatch("Item", vec![VARIANT::from(idx)]) else {
            continue;
        };
        let entry_id = store_folder
            .get_string("EntryID")
            .filter(|s| !s.trim().is_empty());
        let store_name = store_folder
            .get_string("Name")
            .filter(|s| !s.trim().is_empty());
        roots.push(FolderWalkRoot {
            entry_id,
            store_name,
            handle: store_folder,
        });
    }

    let walked = walk_outlook_folders_bfs(
        roots,
        target_item_type,
        FolderWalkLimits::default(),
        visit_com_subfolders,
    );

    Ok(walked
        .into_iter()
        .map(|w| DiscoveredFolder {
            entry_id: w.entry_id,
            name: w.name,
            path: w.path,
            store_name: w.store_name,
            folder: w.handle,
        })
        .collect())
}

fn visit_com_subfolders(
    parent: &DispObject,
    cap: usize,
    visit: &mut dyn FnMut(Option<FolderWalkChild<DispObject>>) -> bool,
) {
    let Ok(subfolders) = parent.get_dispatch("Folders") else {
        return;
    };
    let count = subfolders.get_i32("Count").unwrap_or(0);
    let bounded = bounded_outlook_scan_cap(count, cap, 0);
    let mut consecutive_errors = 0usize;
    for idx in 1..=bounded {
        let Ok(folder) = subfolders.call_dispatch("Item", vec![VARIANT::from(idx)]) else {
            consecutive_errors += 1;
            if !visit(None) || consecutive_errors >= MAX_CONSECUTIVE_FOLDER_ERRORS {
                break;
            }
            continue;
        };
        consecutive_errors = 0;
        let child = FolderWalkChild {
            entry_id: folder.get_string("EntryID").unwrap_or_default(),
            name: folder.get_string("Name").unwrap_or_default(),
            default_item_type: folder.get_i32("DefaultItemType"),
            handle: folder,
        };
        if !visit(Some(child)) {
            break;
        }
    }
}

/// Converts discovered folders into raw mail folder records.
#[must_use]
pub fn to_raw_mail_folders(folders: &[DiscoveredFolder]) -> Vec<RawOlkFolder> {
    folders
        .iter()
        .map(|f| RawOlkFolder {
            entry_id: f.entry_id.clone(),
            path: f.path.clone(),
        })
        .collect()
}

/// Converts discovered folders into raw calendar folder records.
#[must_use]
pub fn to_raw_calendars(folders: &[DiscoveredFolder]) -> Vec<RawOlkCalendar> {
    folders
        .iter()
        .map(|f| RawOlkCalendar {
            entry_id: f.entry_id.clone(),
            name: f.name.clone(),
            store_name: f.store_name.clone(),
        })
        .collect()
}

/// Converts discovered folders into raw task-list folder records.
#[must_use]
pub fn to_raw_task_lists(folders: &[DiscoveredFolder]) -> Vec<RawOlkTaskList> {
    folders
        .iter()
        .map(|f| RawOlkTaskList {
            entry_id: f.entry_id.clone(),
            name: f.name.clone(),
        })
        .collect()
}

/// Extracts a [`RawOlkMessage`] from an Outlook COM `MailItem` (`Class == 43`).
#[must_use]
pub fn extract_raw_message(
    item: &DispObject,
    mailbox: &str,
    include_body: bool,
) -> Option<RawOlkMessage> {
    if item.get_i32("Class") != Some(OL_CLASS_MAIL) {
        return None;
    }
    let entry_id = item.get_string("EntryID")?;
    if entry_id.trim().is_empty() {
        return None;
    }
    let subject = item.get_string("Subject").unwrap_or_default();
    let sender_name = item.get_string("SenderName").unwrap_or_default();
    let sender_email = item.get_string("SenderEmailAddress").unwrap_or_default();
    let to = split_semicolon_list(item.get_string("To").as_deref());
    let cc = split_semicolon_list(item.get_string("CC").as_deref());
    let received_utc = item
        .get_ole_date("ReceivedTime")
        .and_then(ole_local_date_to_utc);
    let unread = item.get_bool("UnRead").unwrap_or(false);
    let flagged = item.get_i32("FlagIcon").unwrap_or(0) != 0
        || item.get_bool("IsMarkedAsTask").unwrap_or(false);
    let conversation_id = item
        .get_string("ConversationID")
        .filter(|s| !s.trim().is_empty());
    let categories = split_category_list(item.get_string("Categories").as_deref());

    let body_text = if include_body {
        item.get_string("Body")
    } else {
        None
    };
    let html_body = if include_body {
        item.get_string("HTMLBody")
    } else {
        None
    };
    let attachments = if include_body {
        extract_attachments(item)
    } else {
        Vec::new()
    };

    Some(RawOlkMessage {
        entry_id,
        mailbox: mailbox.to_string(),
        subject,
        sender_name,
        sender_email,
        to,
        cc,
        received_utc,
        unread,
        flagged,
        conversation_id,
        categories,
        body_text,
        html_body,
        attachments,
    })
}

fn extract_attachments(item: &DispObject) -> Vec<RawOlkAttachment> {
    let Ok(atts) = item.get_dispatch("Attachments") else {
        return Vec::new();
    };
    let count = atts.get_i32("Count").unwrap_or(0).max(0).min(64);
    let mut out = Vec::new();
    for idx in 1..=count {
        let Ok(att) = atts.call_dispatch("Item", vec![VARIANT::from(idx)]) else {
            continue;
        };
        let filename = att
            .get_string("FileName")
            .or_else(|| att.get_string("DisplayName"));
        let size_bytes = att
            .get_i32("Size")
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0);
        out.push(RawOlkAttachment {
            filename,
            size_bytes,
        });
    }
    out
}

/// Extracts a [`RawOlkEvent`] from an Outlook COM `AppointmentItem` (`Class == 26`).
#[must_use]
pub fn extract_raw_event(item: &DispObject, calendar_id: &str) -> Option<RawOlkEvent> {
    if item.get_i32("Class") != Some(OL_CLASS_APPOINTMENT) {
        return None;
    }
    let entry_id = item.get_string("EntryID").unwrap_or_default();
    let global_id = item
        .get_string("GlobalAppointmentID")
        .filter(|s| !s.trim().is_empty());
    if entry_id.trim().is_empty() && global_id.is_none() {
        return None;
    }
    let start_utc = item
        .get_ole_date("StartUTC")
        .and_then(ole_date_to_utc)
        .or_else(|| item.get_ole_date("Start").and_then(ole_local_date_to_utc));
    let end_utc = item
        .get_ole_date("EndUTC")
        .and_then(ole_date_to_utc)
        .or_else(|| item.get_ole_date("End").and_then(ole_local_date_to_utc));
    let mut attendees = split_semicolon_list(item.get_string("RequiredAttendees").as_deref());
    attendees.extend(split_semicolon_list(
        item.get_string("OptionalAttendees").as_deref(),
    ));

    Some(RawOlkEvent {
        entry_id,
        global_id,
        calendar_id: calendar_id.to_string(),
        subject: item.get_string("Subject").unwrap_or_default(),
        start_utc,
        end_utc,
        all_day: item.get_bool("AllDayEvent").unwrap_or(false),
        location: item.get_string("Location"),
        body: item.get_string("Body"),
        organizer: item.get_string("Organizer"),
        attendees,
        is_recurring: item.get_bool("IsRecurring").unwrap_or(false),
        meeting_status: item.get_i32("MeetingStatus"),
    })
}

/// Extracts a [`RawOlkContact`] from an Outlook COM `ContactItem` (`Class == 40`).
#[must_use]
pub fn extract_raw_contact(item: &DispObject) -> Option<RawOlkContact> {
    if item.get_i32("Class") != Some(OL_CLASS_CONTACT) {
        return None;
    }
    let entry_id = item.get_string("EntryID")?;
    if entry_id.trim().is_empty() {
        return None;
    }
    let mut emails = Vec::new();
    for prop in ["Email1Address", "Email2Address", "Email3Address"] {
        if let Some(val) = item.get_string(prop)
            && !val.trim().is_empty()
        {
            emails.push(val);
        }
    }
    let mut phones = Vec::new();
    for prop in [
        "BusinessTelephoneNumber",
        "MobileTelephoneNumber",
        "HomeTelephoneNumber",
        "PrimaryTelephoneNumber",
    ] {
        if let Some(val) = item.get_string(prop)
            && !val.trim().is_empty()
        {
            phones.push(val);
        }
    }
    Some(RawOlkContact {
        entry_id,
        full_name: item.get_string("FullName").unwrap_or_default(),
        first_name: item.get_string("FirstName").unwrap_or_default(),
        last_name: item.get_string("LastName").unwrap_or_default(),
        company: item.get_string("CompanyName").unwrap_or_default(),
        job_title: item.get_string("JobTitle").unwrap_or_default(),
        emails,
        phones,
        body: item.get_string("Body"),
    })
}

/// Extracts a [`RawOlkTask`] from an Outlook COM `TaskItem` (`Class == 48`).
#[must_use]
pub fn extract_raw_task(item: &DispObject, list_id: &str) -> Option<RawOlkTask> {
    if item.get_i32("Class") != Some(OL_CLASS_TASK) {
        return None;
    }
    let entry_id = item.get_string("EntryID")?;
    if entry_id.trim().is_empty() {
        return None;
    }
    let due_date = item
        .get_ole_date("DueDate")
        .and_then(ole_date_to_naive)
        .map(|dt| dt.date());
    let completed_utc = item
        .get_ole_date("DateCompleted")
        .and_then(ole_local_date_to_utc);
    Some(RawOlkTask {
        entry_id,
        list_id: list_id.to_string(),
        subject: item.get_string("Subject").unwrap_or_default(),
        body: item.get_string("Body"),
        complete: item.get_bool("Complete").unwrap_or(false),
        status_code: item.get_i32("Status"),
        due_date,
        completed_utc,
    })
}

fn split_semicolon_list(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw else {
        return Vec::new();
    };
    s.split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn split_category_list(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw else {
        return Vec::new();
    };
    s.split([',', ';'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(ToString::to_string)
        .collect()
}
