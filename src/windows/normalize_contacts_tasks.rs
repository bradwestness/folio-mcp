//! Cross-platform normalization, filtering, and sanitization for Windows Classic Outlook
//! COM Contacts and Tasks.

use std::collections::HashSet;

use chrono::{DateTime, NaiveDate, Utc};

use crate::config::HARD_MAX_RESULTS;
use crate::model::{ContactRecord, TaskItem, TaskListSummary};
use crate::sanitize::{sanitize_single_line, sanitize_text};
use crate::windows::normalize_calendar::sanitize_dedup;
use crate::windows::{MAX_OLK_ID_BYTES, MAX_OUTLOOK_CONTACTS, MAX_OUTLOOK_TASKS, format_olk_id};

const MAX_TASK_LISTS: usize = 128;
const MAX_CONTACT_EMAILS: usize = 16;
const MAX_CONTACT_PHONES: usize = 16;

/// Raw contact extracted from Outlook COM `ContactItem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOlkContact {
    /// Contact `EntryID`.
    pub entry_id: String,
    /// `FullName`.
    pub full_name: String,
    /// `FirstName`.
    pub first_name: String,
    /// `LastName`.
    pub last_name: String,
    /// `CompanyName`.
    pub company: String,
    /// `JobTitle`.
    pub job_title: String,
    /// Email addresses (`Email1Address`..`Email3Address`).
    pub emails: Vec<String>,
    /// Phone numbers (`BusinessTelephoneNumber`, `MobileTelephoneNumber`, `HomeTelephoneNumber`).
    pub phones: Vec<String>,
    /// Optional `Body` notes.
    pub body: Option<String>,
}

/// Raw task folder extracted from Outlook COM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOlkTaskList {
    /// Folder `EntryID`.
    pub entry_id: String,
    /// Display name.
    pub name: String,
}

/// Raw task extracted from Outlook COM `TaskItem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOlkTask {
    /// Task `EntryID`.
    pub entry_id: String,
    /// Owning task folder `EntryID`.
    pub list_id: String,
    /// Task `Subject`.
    pub subject: String,
    /// Optional `Body` notes.
    pub body: Option<String>,
    /// Whether `Complete` is `true`.
    pub complete: bool,
    /// Outlook `OlTaskStatus` (`0`=`NotStarted`, `1`=`InProgress`, `2`=`Complete`, `3`=`Waiting`, `4`=`Deferred`).
    pub status_code: Option<i32>,
    /// Optional due date.
    pub due_date: Option<NaiveDate>,
    /// Optional completion timestamp in UTC.
    pub completed_utc: Option<DateTime<Utc>>,
}

/// Filters, sanitizes, and sorts Outlook contacts matching an optional case-insensitive `query`.
#[must_use]
pub fn normalize_contacts_search(
    raw: Vec<RawOlkContact>,
    query: Option<&str>,
    limit: usize,
    max_note_chars: usize,
) -> Vec<ContactRecord> {
    let effective_limit = limit.min(HARD_MAX_RESULTS);
    if effective_limit == 0 {
        return Vec::new();
    }
    let needle = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut records: Vec<ContactRecord> = raw
        .into_iter()
        .take(MAX_OUTLOOK_CONTACTS)
        .filter_map(|c| build_contact_record(&c, max_note_chars))
        .filter(|rec| {
            let Some(ref q) = needle else {
                return true;
            };
            contact_matches(rec, q)
        })
        .collect();

    records.sort_by(|a, b| {
        a.full_name
            .to_ascii_lowercase()
            .cmp(&b.full_name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    records.truncate(effective_limit);
    records
}

/// Finds a single Outlook contact by exact `EntryID` or case-insensitive exact email address.
#[must_use]
pub fn find_olk_contact_exact(
    raw: Vec<RawOlkContact>,
    contact_id: &str,
    max_note_chars: usize,
) -> Option<ContactRecord> {
    let target = contact_id.trim();
    if target.is_empty() {
        return None;
    }
    let records: Vec<ContactRecord> = raw
        .into_iter()
        .take(MAX_OUTLOOK_CONTACTS)
        .filter_map(|c| build_contact_record(&c, max_note_chars))
        .collect();

    records
        .iter()
        .find(|c| c.id == target)
        .or_else(|| {
            records
                .iter()
                .find(|c| c.emails.iter().any(|e| e.eq_ignore_ascii_case(target)))
        })
        .cloned()
}

/// Normalizes Outlook task folders into [`TaskListSummary`] items with `olk:` IDs.
#[must_use]
pub fn normalize_task_lists(raw: Vec<RawOlkTaskList>) -> Vec<TaskListSummary> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for list in raw {
        let id = sanitize_single_line(&list.entry_id, MAX_OLK_ID_BYTES);
        if id.is_empty() || !seen.insert(id.clone()) {
            continue;
        }
        let name = sanitize_single_line(&list.name, 256);
        let name = if name.is_empty() {
            "Tasks".to_string()
        } else {
            name
        };
        out.push(TaskListSummary {
            id: format_olk_id(&id),
            name,
        });
        if out.len() >= MAX_TASK_LISTS {
            break;
        }
    }
    out.sort_by_key(|a| a.name.to_ascii_lowercase());
    out
}

/// Filters, sanitizes, sorts, and bounds Outlook tasks.
#[must_use]
pub fn normalize_tasks(
    raw: Vec<RawOlkTask>,
    include_completed: bool,
    limit: usize,
    max_body_chars: usize,
) -> Vec<TaskItem> {
    let effective_limit = limit.min(HARD_MAX_RESULTS);
    if effective_limit == 0 {
        return Vec::new();
    }

    let mut tasks = Vec::new();
    for t in raw {
        let is_done = t.complete || t.status_code == Some(2);
        if !include_completed && is_done {
            continue;
        }
        if tasks.len() >= MAX_OUTLOOK_TASKS {
            break;
        }
        let id = sanitize_single_line(&t.entry_id, MAX_OLK_ID_BYTES);
        if id.is_empty() {
            continue;
        }
        let list_id = sanitize_single_line(&t.list_id, MAX_OLK_ID_BYTES);
        let title = sanitize_single_line(&t.subject, 512);
        let notes = t
            .body
            .as_deref()
            .map(|s| sanitize_text(s, max_body_chars))
            .filter(|s| !s.is_empty());
        let status = Some(match (is_done, t.status_code) {
            (true, _) => "completed".to_string(),
            (false, Some(1)) => "IN-PROCESS".to_string(),
            (false, _) => "needsAction".to_string(),
        });
        let due = t.due_date.map(|d| d.format("%Y-%m-%d").to_string());
        let completed = is_done
            .then_some(t.completed_utc)
            .flatten()
            .map(|dt| dt.to_rfc3339());
        tasks.push(TaskItem {
            id,
            list_id: format_olk_id(&list_id),
            title,
            notes,
            status,
            due,
            completed,
        });
    }

    tasks.sort_by(|a, b| {
        a.due
            .as_deref()
            .unwrap_or("9999-99-99")
            .cmp(b.due.as_deref().unwrap_or("9999-99-99"))
            .then_with(|| {
                a.title
                    .to_ascii_lowercase()
                    .cmp(&b.title.to_ascii_lowercase())
            })
    });
    tasks.truncate(effective_limit);
    tasks
}

fn build_contact_record(raw: &RawOlkContact, max_note_chars: usize) -> Option<ContactRecord> {
    let id = sanitize_single_line(&raw.entry_id, MAX_OLK_ID_BYTES);
    if id.is_empty() {
        return None;
    }
    let full = sanitize_single_line(&raw.full_name, 256);
    let combined = sanitize_single_line(
        &format!("{} {}", raw.first_name.trim(), raw.last_name.trim()),
        256,
    );
    let org = sanitize_single_line(&raw.company, 256);
    let emails = sanitize_dedup(&raw.emails, MAX_CONTACT_EMAILS, 256);
    let phones = sanitize_dedup(&raw.phones, MAX_CONTACT_PHONES, 64);

    let full_name = if !full.is_empty() {
        full
    } else if !combined.is_empty() {
        combined
    } else if !org.is_empty() {
        org.clone()
    } else {
        let first_email = emails.first()?;
        first_email.clone()
    };

    let organization = (!org.is_empty()).then_some(org);
    let title_clean = sanitize_single_line(&raw.job_title, 256);
    let title = (!title_clean.is_empty()).then_some(title_clean);
    let note = raw
        .body
        .as_deref()
        .map(|s| sanitize_text(s, max_note_chars))
        .filter(|s| !s.is_empty());

    Some(ContactRecord {
        id,
        full_name,
        emails,
        phones,
        organization,
        title,
        note,
    })
}

fn contact_matches(rec: &ContactRecord, needle_lower: &str) -> bool {
    rec.full_name.to_ascii_lowercase().contains(needle_lower)
        || rec
            .emails
            .iter()
            .any(|e| e.to_ascii_lowercase().contains(needle_lower))
        || rec
            .organization
            .as_deref()
            .is_some_and(|o| o.to_ascii_lowercase().contains(needle_lower))
        || rec
            .title
            .as_deref()
            .is_some_and(|t| t.to_ascii_lowercase().contains(needle_lower))
}
