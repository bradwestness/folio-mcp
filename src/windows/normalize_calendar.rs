//! Cross-platform normalization, filtering, and sanitization for Windows Classic Outlook
//! COM Calendars and Events.

use std::collections::HashSet;

use chrono::{DateTime, Utc};

use crate::config::HARD_MAX_RESULTS;
use crate::error::{FolioError, Result};
use crate::model::{CalendarEvent, CalendarSummary};
use crate::sanitize::{sanitize_single_line, sanitize_text};
use crate::windows::{MAX_OLK_ID_BYTES, MAX_OUTLOOK_EVENTS, format_olk_id, parse_olk_id};

const MAX_CALENDARS: usize = 128;
const MAX_ATTENDEES: usize = 100;

/// Raw calendar folder extracted from Outlook COM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOlkCalendar {
    /// Outlook folder `EntryID`.
    pub entry_id: String,
    /// Folder display name.
    pub name: String,
    /// Optional owning store display name (e.g. mailbox email).
    pub store_name: Option<String>,
}

/// Raw calendar event extracted from Outlook COM `AppointmentItem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOlkEvent {
    /// Item `EntryID`.
    pub entry_id: String,
    /// Optional `GlobalAppointmentID` (shared across recurring instances).
    pub global_id: Option<String>,
    /// Parent calendar folder `EntryID`.
    pub calendar_id: String,
    /// Event `Subject`.
    pub subject: String,
    /// Start timestamp in UTC.
    pub start_utc: Option<DateTime<Utc>>,
    /// End timestamp in UTC.
    pub end_utc: Option<DateTime<Utc>>,
    /// Whether `AllDayEvent` is `true`.
    pub all_day: bool,
    /// Optional `Location`.
    pub location: Option<String>,
    /// Optional `Body`.
    pub body: Option<String>,
    /// Optional `Organizer`.
    pub organizer: Option<String>,
    /// Attendee strings parsed from `RequiredAttendees` / `OptionalAttendees`.
    pub attendees: Vec<String>,
    /// Whether `IsRecurring` is `true`.
    pub is_recurring: bool,
    /// Outlook `MeetingStatus` (`5` or `7` indicates cancelled).
    pub meeting_status: Option<i32>,
}

/// Resolves an optional `olk:<id>` filter against discovered Outlook folder IDs.
pub fn resolve_olk_target_id<'a>(
    available_ids: &'a [String],
    requested: Option<&str>,
) -> Result<Option<&'a str>> {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let target = parse_olk_id(raw).ok_or_else(|| {
        FolioError::InvalidArgument(
            "windows_outlook requires an 'olk:<id>' identifier (or omit it to query all folders)"
                .into(),
        )
    })?;
    available_ids
        .iter()
        .find(|id| id.as_str() == target)
        .map(|id| Some(id.as_str()))
        .ok_or_else(|| {
            FolioError::InvalidArgument(format!("Outlook folder '{raw}' not found in profile"))
        })
}

/// Normalizes Outlook calendar folders into [`CalendarSummary`] items with `olk:` IDs.
#[must_use]
pub fn normalize_calendars(raw: Vec<RawOlkCalendar>) -> Vec<CalendarSummary> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for cal in raw {
        let id = sanitize_single_line(&cal.entry_id, MAX_OLK_ID_BYTES);
        if id.is_empty() || !seen.insert(id.clone()) {
            continue;
        }
        let name = sanitize_single_line(&cal.name, 256);
        let name = if name.is_empty() {
            "Calendar".to_string()
        } else {
            name
        };
        let description = cal
            .store_name
            .as_deref()
            .map(|s| sanitize_single_line(s, 128))
            .filter(|s| !s.is_empty())
            .map(|store| format!("Outlook COM ({store})"));
        out.push(CalendarSummary {
            id: format_olk_id(&id),
            name,
            description,
            components: vec!["VEVENT".to_string()],
        });
        if out.len() >= MAX_CALENDARS {
            break;
        }
    }
    out.sort_by_key(|a| a.name.to_ascii_lowercase());
    out
}

/// Filters Outlook events overlapping `[window_start, window_end]`, sorts chronologically,
/// sanitizes all fields, and clamps to `limit`.
#[must_use]
pub fn normalize_events(
    raw: Vec<RawOlkEvent>,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    limit: usize,
    max_body_chars: usize,
) -> Vec<CalendarEvent> {
    let effective_limit = limit.min(HARD_MAX_RESULTS);
    if effective_limit == 0 {
        return Vec::new();
    }

    let mut matched: Vec<(i64, String, CalendarEvent)> = Vec::new();
    for ev in raw.into_iter().take(MAX_OUTLOOK_EVENTS) {
        let Some(start_dt) = ev.start_utc else {
            continue;
        };
        let end_dt = ev.end_utc.unwrap_or(start_dt);
        if end_dt < window_start || start_dt >= window_end {
            continue;
        }

        let uid_raw = ev
            .global_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&ev.entry_id);
        let uid = sanitize_single_line(uid_raw, MAX_OLK_ID_BYTES);
        if uid.is_empty() {
            continue;
        }
        let cal_id = sanitize_single_line(&ev.calendar_id, MAX_OLK_ID_BYTES);
        let summary = sanitize_single_line(&ev.subject, 512);
        let (start_str, end_str) = if ev.all_day {
            (
                start_dt.format("%Y-%m-%d").to_string(),
                end_dt.format("%Y-%m-%d").to_string(),
            )
        } else {
            (start_dt.to_rfc3339(), end_dt.to_rfc3339())
        };
        let location = ev
            .location
            .as_deref()
            .map(|s| sanitize_single_line(s, 512))
            .filter(|s| !s.is_empty());
        let description = ev
            .body
            .as_deref()
            .map(|s| sanitize_text(s, max_body_chars))
            .filter(|s| !s.is_empty());
        let organizer = ev
            .organizer
            .as_deref()
            .map(|s| sanitize_single_line(s, 256))
            .filter(|s| !s.is_empty());
        let attendees = sanitize_dedup(&ev.attendees, MAX_ATTENDEES, 256);
        let status = match ev.meeting_status {
            Some(5 | 7) => Some("CANCELLED".to_string()),
            _ => Some("CONFIRMED".to_string()),
        };
        let recurrence_id = ev.is_recurring.then(|| start_dt.to_rfc3339());

        let event = CalendarEvent {
            uid: uid.clone(),
            calendar_id: format_olk_id(&cal_id),
            summary,
            start: Some(start_str),
            end: Some(end_str),
            all_day: ev.all_day,
            location,
            description,
            organizer,
            attendees,
            status,
            recurrence_rule: None,
            recurrence_id,
        };
        matched.push((start_dt.timestamp(), uid, event));
    }

    matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    matched
        .into_iter()
        .take(effective_limit)
        .map(|(_, _, e)| e)
        .collect()
}

pub(crate) fn sanitize_dedup(items: &[String], max_items: usize, max_chars: usize) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in items {
        let clean = sanitize_single_line(raw, max_chars);
        if !clean.is_empty() && seen.insert(clean.to_ascii_lowercase()) {
            out.push(clean);
            if out.len() >= max_items {
                break;
            }
        }
    }
    out
}
