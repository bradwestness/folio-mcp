//! Pure-Rust normalization, sanitization, filtering, and bounds enforcement for
//! macOS `EventKit` Calendars, Events, and Reminders.

use std::collections::HashSet;

use chrono::{DateTime, Duration, TimeZone, Utc};

use crate::error::{FolioError, Result};
use crate::macos::{MAX_EK_ID_BYTES, format_ek_id, has_ek_id_prefix, parse_ek_id};
use crate::model::{CalendarEvent, CalendarSummary, TaskItem, TaskListSummary};
use crate::sanitize::{sanitize_single_line, sanitize_text};

/// Maximum calendars returned from `EventKit`.
pub const MAX_MACOS_CALENDARS: usize = 64;
/// Maximum events collected from `EventKit` before sorting and truncating.
pub const MAX_MACOS_EVENTS: usize = 4_096;
/// Maximum reminder lists returned from `EventKit`.
pub const MAX_MACOS_TASK_LISTS: usize = 64;
/// Maximum reminders collected from `EventKit` before sorting and truncating.
pub const MAX_MACOS_TASKS: usize = 4_096;

const MAX_EVENT_ATTENDEES: usize = 64;
/// Apple documents a 4-year maximum span per `predicateForEventsWithStartDate:endDate:calendars:` call.
const EVENTKIT_CHUNK_DAYS: i64 = 365 * 4 - 1;
const MAX_EVENTKIT_CHUNKS: usize = 8;

/// Raw calendar metadata extracted from an `EKCalendar`.
#[derive(Debug, Clone)]
pub struct RawMacCalendar {
    /// `EKCalendar.calendarIdentifier`.
    pub identifier: String,
    /// `EKCalendar.title`.
    pub title: String,
    /// Optional `EKSource.title` (e.g. `iCloud`, `Work`).
    pub source_title: Option<String>,
    /// Calendar type label (`local`, `caldav`, `exchange`, `subscription`, `birthday`).
    pub calendar_type: Option<String>,
}

/// Raw event occurrence extracted from an `EKEvent`.
#[derive(Debug, Clone)]
pub struct RawMacEvent {
    /// Stable event identifier (`calendarItemExternalIdentifier` or `eventIdentifier`).
    pub uid: String,
    /// Owning `EKCalendar.calendarIdentifier`.
    pub calendar_id: String,
    /// Event title (`EKEvent.title`).
    pub summary: String,
    /// Occurrence start timestamp in UTC seconds since UNIX epoch.
    pub start_epoch_secs: Option<i64>,
    /// Occurrence end timestamp in UTC seconds since UNIX epoch.
    pub end_epoch_secs: Option<i64>,
    /// Whether `EKEvent.isAllDay` is true.
    pub all_day: bool,
    /// Optional location.
    pub location: Option<String>,
    /// Optional notes/description.
    pub notes: Option<String>,
    /// Optional organizer string.
    pub organizer: Option<String>,
    /// Attendee strings.
    pub attendees: Vec<String>,
    /// Event status (`CONFIRMED`, `TENTATIVE`, `CANCELLED`).
    pub status: Option<String>,
    /// Whether this event has recurrence rules (`hasRecurrenceRules`).
    pub is_recurring: bool,
    /// Optional `occurrenceDate` epoch seconds for recurring occurrences.
    pub occurrence_epoch_secs: Option<i64>,
}

/// Raw reminder list extracted from an `EKCalendar` of type `Reminder`.
#[derive(Debug, Clone)]
pub struct RawMacReminderList {
    /// `EKCalendar.calendarIdentifier`.
    pub identifier: String,
    /// `EKCalendar.title`.
    pub title: String,
}

/// Raw reminder item extracted from an `EKReminder`.
#[derive(Debug, Clone)]
pub struct RawMacReminder {
    /// `EKCalendarItem.calendarItemIdentifier`.
    pub identifier: String,
    /// Owning `EKCalendar.calendarIdentifier`.
    pub list_id: String,
    /// Reminder title.
    pub title: String,
    /// Optional notes.
    pub notes: Option<String>,
    /// Whether `EKReminder.isCompleted` is true.
    pub completed: bool,
    /// Formatted due date or timestamp (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS`).
    pub due: Option<String>,
    /// Optional completion timestamp in UTC seconds since UNIX epoch.
    pub completion_epoch_secs: Option<i64>,
}

/// Splits `[start, end)` into <= 4-year chunks compliant with Apple's `EventKit` predicate limit,
/// capped at 8 windows.
#[must_use]
pub fn chunk_eventkit_window(
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
    if end <= start {
        return Vec::new();
    }
    let mut chunks = Vec::new();
    let mut cursor = start;
    let step = Duration::days(EVENTKIT_CHUNK_DAYS);
    while cursor < end && chunks.len() < MAX_EVENTKIT_CHUNKS {
        let next = cursor
            .checked_add_signed(step)
            .map_or(end, |dt| dt.min(end));
        if next <= cursor {
            break;
        }
        chunks.push((cursor, next));
        cursor = next;
    }
    chunks
}

/// Resolves an optional caller `calendar_id` or `list_id` (accepting `ek:<id>` or raw `<id>`)
/// against a list of valid `EventKit` identifiers, enforcing strict scoping.
pub fn resolve_ek_target_id<'a>(
    available_ids: &'a [String],
    requested: Option<&str>,
) -> Result<Option<&'a str>> {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let target = if has_ek_id_prefix(raw) {
        parse_ek_id(raw).ok_or_else(|| {
            FolioError::InvalidArgument(format!("invalid EventKit identifier '{raw}'"))
        })?
    } else {
        raw
    };
    available_ids
        .iter()
        .map(String::as_str)
        .find(|&id| id == target)
        .map(Some)
        .ok_or_else(|| {
            FolioError::InvalidArgument(format!(
                "EventKit collection '{raw}' not found (call list_calendars or list_task_lists first)"
            ))
        })
}

/// Sanitizes, deduplicates, and bounds raw `EventKit` calendars into [`CalendarSummary`] items.
#[must_use]
pub fn normalize_calendars(raw: Vec<RawMacCalendar>) -> Vec<CalendarSummary> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        if out.len() >= MAX_MACOS_CALENDARS {
            break;
        }
        let clean_id = sanitize_single_line(&item.identifier, MAX_EK_ID_BYTES);
        if clean_id.is_empty() || !seen.insert(clean_id.clone()) {
            continue;
        }
        let name = sanitize_single_line(&item.title, 256);
        let name = if name.is_empty() {
            clean_id.clone()
        } else {
            name
        };
        let description = Some(build_calendar_description(
            item.source_title.as_deref(),
            item.calendar_type.as_deref(),
        ));
        out.push(CalendarSummary {
            id: format_ek_id(&clean_id),
            name,
            description,
            components: vec!["VEVENT".to_string()],
        });
    }
    out.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

fn build_calendar_description(source: Option<&str>, cal_type: Option<&str>) -> String {
    let src = source
        .map(|s| sanitize_single_line(s, 128))
        .filter(|s| !s.is_empty());
    let kind = cal_type
        .map(|t| sanitize_single_line(t, 64))
        .filter(|t| !t.is_empty());
    match (src, kind) {
        (Some(s), Some(k)) => format!("EventKit ({s}, {k})"),
        (Some(s), None) => format!("EventKit ({s})"),
        (None, Some(k)) => format!("EventKit ({k})"),
        (None, None) => "EventKit".to_string(),
    }
}

/// Sanitizes, filters to `[win_start, win_end)`, deduplicates, sorts chronologically, and bounds
/// raw `EventKit` events into [`CalendarEvent`] items.
#[must_use]
pub fn normalize_events(
    raw: Vec<RawMacEvent>,
    win_start: DateTime<Utc>,
    win_end: DateTime<Utc>,
    limit: usize,
    max_body_chars: usize,
) -> Vec<CalendarEvent> {
    let effective_limit = limit.min(MAX_MACOS_EVENTS);
    if effective_limit == 0 {
        return Vec::new();
    }

    let mut keyed: Vec<(Option<i64>, CalendarEvent)> = Vec::new();
    let mut seen_keys: HashSet<(String, Option<i64>, String)> = HashSet::new();

    for item in raw.into_iter().take(MAX_MACOS_EVENTS) {
        if let Some(start_ts) = item.start_epoch_secs
            && let Some(start_dt) = Utc.timestamp_opt(start_ts, 0).single()
        {
            let end_dt = item
                .end_epoch_secs
                .and_then(|e| Utc.timestamp_opt(e, 0).single())
                .filter(|&e| e > start_dt)
                .unwrap_or(start_dt);
            if start_dt >= win_end || (end_dt <= win_start && start_dt < win_start) {
                continue;
            }
        }

        let uid = sanitize_single_line(&item.uid, 256);
        let cal_clean = sanitize_single_line(&item.calendar_id, MAX_EK_ID_BYTES);
        let dedup_key = (uid.clone(), item.start_epoch_secs, cal_clean.clone());
        if !uid.is_empty() && !seen_keys.insert(dedup_key) {
            continue;
        }

        let summary = sanitize_single_line(&item.summary, 512);
        let summary = if summary.is_empty() {
            "(untitled event)".to_string()
        } else {
            summary
        };
        let start = item
            .start_epoch_secs
            .and_then(|ts| format_epoch(ts, item.all_day));
        let end = item
            .end_epoch_secs
            .and_then(|ts| format_epoch(ts, item.all_day));
        let recurrence_id = if item.is_recurring {
            item.occurrence_epoch_secs
                .or(item.start_epoch_secs)
                .and_then(|ts| format_epoch(ts, item.all_day))
        } else {
            None
        };
        let attendees: Vec<String> = item
            .attendees
            .into_iter()
            .map(|a| sanitize_single_line(&a, 256))
            .filter(|a| !a.is_empty())
            .take(MAX_EVENT_ATTENDEES)
            .collect();

        keyed.push((
            item.start_epoch_secs,
            CalendarEvent {
                uid,
                calendar_id: format_ek_id(&cal_clean),
                summary,
                start,
                end,
                all_day: item.all_day,
                location: item
                    .location
                    .as_deref()
                    .map(|l| sanitize_single_line(l, 512))
                    .filter(|l| !l.is_empty()),
                description: item
                    .notes
                    .as_deref()
                    .map(|n| sanitize_text(n, max_body_chars))
                    .filter(|n| !n.is_empty()),
                organizer: item
                    .organizer
                    .as_deref()
                    .map(|o| sanitize_single_line(o, 256))
                    .filter(|o| !o.is_empty()),
                attendees,
                status: item
                    .status
                    .as_deref()
                    .map(|s| sanitize_single_line(s, 32))
                    .filter(|s| !s.is_empty()),
                recurrence_rule: item.is_recurring.then(|| "RECURRING".to_string()),
                recurrence_id,
            },
        ));
    }

    keyed.sort_by(|(ts_a, ev_a), (ts_b, ev_b)| {
        ts_a.is_none()
            .cmp(&ts_b.is_none())
            .then_with(|| ts_a.cmp(ts_b))
            .then_with(|| ev_a.uid.cmp(&ev_b.uid))
            .then_with(|| ev_a.calendar_id.cmp(&ev_b.calendar_id))
    });
    keyed.truncate(effective_limit);
    keyed.into_iter().map(|(_, ev)| ev).collect()
}

/// Sanitizes, deduplicates, sorts, and bounds raw `EventKit` reminder lists.
#[must_use]
pub fn normalize_reminder_lists(raw: Vec<RawMacReminderList>) -> Vec<TaskListSummary> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        if out.len() >= MAX_MACOS_TASK_LISTS {
            break;
        }
        let clean_id = sanitize_single_line(&item.identifier, MAX_EK_ID_BYTES);
        if clean_id.is_empty() || !seen.insert(clean_id.clone()) {
            continue;
        }
        let name = sanitize_single_line(&item.title, 256);
        let name = if name.is_empty() {
            clean_id.clone()
        } else {
            name
        };
        out.push(TaskListSummary {
            id: format_ek_id(&clean_id),
            name,
        });
    }
    out.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

/// Sanitizes, filters by completion state, sorts by due date, and bounds raw `EventKit` reminders.
#[must_use]
pub fn normalize_reminders(
    raw: Vec<RawMacReminder>,
    include_completed: bool,
    limit: usize,
    max_body_chars: usize,
) -> Vec<TaskItem> {
    let effective_limit = limit.min(MAX_MACOS_TASKS);
    if effective_limit == 0 {
        return Vec::new();
    }
    let mut tasks = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        if !include_completed && item.completed {
            continue;
        }
        if tasks.len() >= MAX_MACOS_TASKS {
            break;
        }
        let id = sanitize_single_line(&item.identifier, 256);
        if !id.is_empty() && !seen.insert(id.clone()) {
            continue;
        }
        let list_clean = sanitize_single_line(&item.list_id, MAX_EK_ID_BYTES);
        let title = sanitize_single_line(&item.title, 512);
        let title = if title.is_empty() {
            "(untitled task)".to_string()
        } else {
            title
        };
        let completed = item
            .completion_epoch_secs
            .and_then(|ts| format_epoch(ts, false));
        tasks.push(TaskItem {
            id,
            list_id: format_ek_id(&list_clean),
            title,
            notes: item
                .notes
                .as_deref()
                .map(|n| sanitize_text(n, max_body_chars))
                .filter(|n| !n.is_empty()),
            status: Some(if item.completed {
                "completed".to_string()
            } else {
                "needsAction".to_string()
            }),
            due: item
                .due
                .as_deref()
                .map(|d| sanitize_single_line(d, 64))
                .filter(|d| !d.is_empty()),
            completed,
        });
    }
    tasks.sort_by(|a, b| {
        a.due
            .is_none()
            .cmp(&b.due.is_none())
            .then_with(|| a.due.cmp(&b.due))
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
    tasks.truncate(effective_limit);
    tasks
}

/// Formats `NSDateComponents` calendar fields into ISO-8601 (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS`),
/// returning `None` if year/month/day are missing or out of range.
#[must_use]
pub fn format_date_components(
    year: Option<i32>,
    month: Option<u32>,
    day: Option<u32>,
    hour: Option<u32>,
    minute: Option<u32>,
    second: Option<u32>,
) -> Option<String> {
    let y = year.filter(|y| (1..=9999).contains(y))?;
    let m = month.filter(|m| (1..=12).contains(m))?;
    let d = day.filter(|d| (1..=31).contains(d))?;
    let _ = chrono::NaiveDate::from_ymd_opt(y, m, d)?;
    if let (Some(h), Some(min)) = (hour.filter(|&h| h < 24), minute.filter(|&min| min < 60)) {
        let s = second.filter(|&s| s < 60).unwrap_or(0);
        Some(format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}"))
    } else {
        Some(format!("{y:04}-{m:02}-{d:02}"))
    }
}

fn format_epoch(secs: i64, all_day: bool) -> Option<String> {
    let dt = Utc.timestamp_opt(secs, 0).single()?;
    if all_day {
        Some(dt.format("%Y-%m-%d").to_string())
    } else {
        Some(dt.to_rfc3339())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_multi_year_eventkit_windows_within_four_year_limit() {
        let s = Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap();
        let e = Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap();
        let chunks = chunk_eventkit_window(s, e);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].0, s);
        assert_eq!(chunks[2].1, e);
        for pair in chunks.windows(2) {
            assert_eq!(pair[0].1, pair[1].0);
        }
        assert_eq!(chunk_eventkit_window(e, s).len(), 0);
    }

    #[test]
    fn formats_date_components_and_rejects_invalid_dates() {
        assert_eq!(
            format_date_components(Some(2026), Some(12), Some(8), None, None, None),
            Some("2026-12-08".into())
        );
        assert_eq!(
            format_date_components(Some(2026), Some(12), Some(8), Some(9), Some(30), None),
            Some("2026-12-08T09:30:00".into())
        );
        assert_eq!(
            format_date_components(Some(2026), Some(2), Some(30), None, None, None),
            None
        );
    }
}
