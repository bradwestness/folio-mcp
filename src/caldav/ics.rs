//! Pure-Rust iCalendar (`VCALENDAR` / `VEVENT` / `VTODO`) line unfolder and parser.

use chrono::{DateTime, Utc};
use chrono_tz::Tz;

use crate::caldav::datetime::{IcalDateTime, TimeWindow, parse_ical_duration};
use crate::caldav::recurrence::{ExpandedEvent, RawVevent, expand_raw_vevents};
use crate::caldav::rrule::MAX_EXPANSION_WORK_TOTAL;
use crate::caldav::tz::extract_tzid_param;
use crate::model::{CalendarEvent, TaskItem};
use crate::sanitize::{sanitize_single_line, sanitize_text};
use crate::webdav::MAX_HREF_BYTES;
use crate::webdav::content_line::{
    find_param, for_each_unfolded_line, split_content_line, starts_with_ignore_ascii_case,
    strip_prefix_ignore_ascii_case, unescape_dav_text,
};

const MAX_PARSED_COMPONENTS: usize = 4_096;
const MAX_EVENT_ATTENDEES: usize = 64;
const MAX_EXDATES: usize = 1_024;
const MAX_RDATES: usize = 1_024;

/// Parses all `VEVENT` components from an iCalendar payload (without recurring expansion).
#[must_use]
pub fn parse_vevents(ics: &str, calendar_id: &str, max_body_chars: usize) -> Vec<CalendarEvent> {
    parse_vevents_bounded(ics, calendar_id, max_body_chars, MAX_PARSED_COMPONENTS)
}

/// Parses and expands `VEVENT` components (including `RRULE`, `RDATE`, `EXDATE`, and
/// `RECURRENCE-ID` overrides) within `[win_start, win_end)`.
#[must_use]
pub fn expand_vevents_in_window(
    ics: &str,
    calendar_id: &str,
    win_start: DateTime<Utc>,
    win_end: DateTime<Utc>,
    max_body_chars: usize,
    max_items: usize,
) -> Vec<CalendarEvent> {
    let mut work_budget = MAX_EXPANSION_WORK_TOTAL;
    let win = TimeWindow {
        start: win_start,
        end: win_end,
    };
    let (expanded, _) = expand_vevents_with_budget(
        ics,
        calendar_id,
        win,
        max_body_chars,
        MAX_PARSED_COMPONENTS,
        max_items,
        &mut work_budget,
    );
    expanded.into_iter().map(|e| e.event).collect()
}

/// Parses up to `max_raw_vevents` raw `VEVENT` components and expands up to `max_output_items`
/// chronologically earliest occurrences within `win`, deducting RRULE work from `work_budget`.
/// Returns `(expanded_events, raw_vevents_parsed)`.
#[must_use]
pub(crate) fn expand_vevents_with_budget(
    ics: &str,
    calendar_id: &str,
    win: TimeWindow,
    max_body_chars: usize,
    max_raw_vevents: usize,
    max_output_items: usize,
    work_budget: &mut usize,
) -> (Vec<ExpandedEvent>, usize) {
    let parse_cap = max_raw_vevents.min(MAX_PARSED_COMPONENTS);
    let out_cap = max_output_items.min(MAX_PARSED_COMPONENTS);
    if parse_cap == 0 || out_cap == 0 {
        return (Vec::new(), 0);
    }
    let raw = parse_raw_vevents_bounded(ics, calendar_id, max_body_chars, parse_cap);
    let parsed_count = raw.len();
    let expanded = expand_raw_vevents(raw, win, out_cap, work_budget);
    (expanded, parsed_count)
}

/// Parses up to `max_items` `VEVENT` components (clamped to `MAX_PARSED_COMPONENTS`).
#[must_use]
pub(crate) fn parse_vevents_bounded(
    ics: &str,
    calendar_id: &str,
    max_body_chars: usize,
    max_items: usize,
) -> Vec<CalendarEvent> {
    parse_raw_vevents_bounded(ics, calendar_id, max_body_chars, max_items)
        .into_iter()
        .map(|r| r.event)
        .collect()
}

pub(crate) fn parse_raw_vevents_bounded(
    ics: &str,
    calendar_id: &str,
    max_body_chars: usize,
    max_items: usize,
) -> Vec<RawVevent> {
    let cap = max_items.min(MAX_PARSED_COMPONENTS);
    if cap == 0 {
        return Vec::new();
    }
    let safe_calendar_id = sanitize_single_line(calendar_id, MAX_HREF_BYTES);
    let mut events = Vec::new();
    let mut current: Option<RawVevent> = None;
    let mut depth = 0usize;

    for_each_unfolded_line(ics, |line| {
        if events.len() >= cap {
            return;
        }
        if current.is_none() && line.eq_ignore_ascii_case("BEGIN:VEVENT") {
            current = Some(RawVevent {
                event: CalendarEvent {
                    uid: String::new(),
                    calendar_id: safe_calendar_id.clone(),
                    summary: "(untitled event)".to_string(),
                    start: None,
                    end: None,
                    all_day: false,
                    location: None,
                    description: None,
                    organizer: None,
                    attendees: Vec::new(),
                    status: None,
                    recurrence_rule: None,
                    recurrence_id: None,
                },
                dtstart: None,
                dtend: None,
                duration: None,
                exdates: Vec::new(),
                rdates: Vec::new(),
                recurrence_id: None,
                recurrence_id_this_and_future: false,
            });
            depth = 1;
            return;
        }
        if let Some(ref mut raw) = current {
            if starts_with_ignore_ascii_case(line, "BEGIN:") {
                depth += 1;
                return;
            }
            if line.eq_ignore_ascii_case("END:VEVENT") && depth == 1 {
                if let Some(done) = current.take() {
                    events.push(done);
                }
                depth = 0;
                return;
            }
            if starts_with_ignore_ascii_case(line, "END:") {
                depth = depth.saturating_sub(1);
                return;
            }
            if depth == 1 {
                apply_event_property(raw, line, max_body_chars);
            }
        }
    });

    events
}

/// Parses all `VTODO` components from an iCalendar payload.
#[must_use]
pub fn parse_vtodos(ics: &str, list_id: &str, max_body_chars: usize) -> Vec<TaskItem> {
    parse_vtodos_bounded(ics, list_id, max_body_chars, MAX_PARSED_COMPONENTS)
}

/// Parses up to `max_items` `VTODO` components (clamped to `MAX_PARSED_COMPONENTS`).
#[must_use]
pub(crate) fn parse_vtodos_bounded(
    ics: &str,
    list_id: &str,
    max_body_chars: usize,
    max_items: usize,
) -> Vec<TaskItem> {
    let cap = max_items.min(MAX_PARSED_COMPONENTS);
    if cap == 0 {
        return Vec::new();
    }
    let safe_list_id = sanitize_single_line(list_id, MAX_HREF_BYTES);
    let mut tasks = Vec::new();
    let mut current: Option<TaskItem> = None;
    let mut depth = 0usize;

    for_each_unfolded_line(ics, |line| {
        if tasks.len() >= cap {
            return;
        }
        if current.is_none() && line.eq_ignore_ascii_case("BEGIN:VTODO") {
            current = Some(TaskItem {
                id: String::new(),
                list_id: safe_list_id.clone(),
                title: "(untitled task)".to_string(),
                notes: None,
                status: None,
                due: None,
                completed: None,
            });
            depth = 1;
            return;
        }
        if let Some(ref mut task) = current {
            if starts_with_ignore_ascii_case(line, "BEGIN:") {
                depth += 1;
                return;
            }
            if line.eq_ignore_ascii_case("END:VTODO") && depth == 1 {
                if let Some(done) = current.take() {
                    tasks.push(done);
                }
                depth = 0;
                return;
            }
            if starts_with_ignore_ascii_case(line, "END:") {
                depth = depth.saturating_sub(1);
                return;
            }
            if depth == 1 {
                apply_todo_property(task, line, max_body_chars);
            }
        }
    });

    tasks
}

fn apply_event_property(raw: &mut RawVevent, line: &str, max_body_chars: usize) {
    let Some((prop_name, params, value)) = split_content_line(line) else {
        return;
    };
    if prop_name.len() > 32 {
        return;
    }

    let ev = &mut raw.event;
    match prop_name.to_ascii_uppercase().as_str() {
        "UID" => ev.uid = sanitize_single_line(value.trim(), 256),
        "SUMMARY" => {
            let summary = sanitize_single_line(&unescape_dav_text(value), 512);
            if !summary.is_empty() {
                ev.summary = summary;
            }
        }
        "LOCATION" => {
            let loc = sanitize_single_line(&unescape_dav_text(value), 512);
            if !loc.is_empty() {
                ev.location = Some(loc);
            }
        }
        "DESCRIPTION" => {
            let desc = sanitize_text(&unescape_dav_text(value), max_body_chars);
            if !desc.is_empty() {
                ev.description = Some(desc);
            }
        }
        "DTSTART" => {
            let (formatted, is_date) = format_ical_datetime(value, &params);
            ev.all_day = is_date;
            if !formatted.is_empty() {
                ev.start = Some(formatted);
            }
            raw.dtstart = IcalDateTime::parse(value, &params);
        }
        "DTEND" => {
            let (formatted, _) = format_ical_datetime(value, &params);
            if !formatted.is_empty() {
                ev.end = Some(formatted);
            }
            raw.dtend = IcalDateTime::parse(value, &params);
        }
        "DURATION" => {
            if let Some(dur) = parse_ical_duration(value) {
                raw.duration = Some(dur);
            }
        }
        "STATUS" => {
            let status = sanitize_single_line(value.trim(), 64);
            if !status.is_empty() {
                ev.status = Some(status);
            }
        }
        "RRULE" => {
            let rrule = sanitize_single_line(value.trim(), 512);
            if !rrule.is_empty() {
                ev.recurrence_rule = Some(rrule);
            }
        }
        "RECURRENCE-ID" => {
            let (formatted, _) = format_ical_datetime(value, &params);
            if !formatted.is_empty() {
                ev.recurrence_id = Some(formatted);
            }
            raw.recurrence_id = IcalDateTime::parse(value, &params);
            raw.recurrence_id_this_and_future = find_param(&params, "RANGE")
                .is_some_and(|r| r.eq_ignore_ascii_case("THISANDFUTURE"));
        }
        "EXDATE" if raw.exdates.len() < MAX_EXDATES => {
            push_ical_date_list(value, &params, &mut raw.exdates, MAX_EXDATES);
        }
        "RDATE" if raw.rdates.len() < MAX_RDATES => {
            push_ical_date_list(value, &params, &mut raw.rdates, MAX_RDATES);
        }
        "ORGANIZER" => {
            if let Some(person) = format_ical_person(value, &params) {
                ev.organizer = Some(person);
            }
        }
        "ATTENDEE" if ev.attendees.len() < MAX_EVENT_ATTENDEES => {
            if let Some(person) = format_ical_person(value, &params) {
                ev.attendees.push(person);
            }
        }
        _ => {}
    }
}

fn push_ical_date_list(value: &str, params: &[&str], out: &mut Vec<IcalDateTime>, cap: usize) {
    if out.len() >= cap
        || find_param(params, "VALUE").is_some_and(|v| v.eq_ignore_ascii_case("PERIOD"))
    {
        return;
    }
    let mut cached_tz: Option<Option<(String, Option<Tz>)>> = None;
    for part in value.split(',').take(cap.saturating_mul(2)) {
        if out.len() >= cap {
            break;
        }
        if let Some(dt) = IcalDateTime::parse_with_tz_resolver(part, || {
            cached_tz
                .get_or_insert_with(|| extract_tzid_param(params))
                .clone()
        }) {
            out.push(dt);
        }
    }
}

fn apply_todo_property(task: &mut TaskItem, line: &str, max_body_chars: usize) {
    let Some((prop_name, params, value)) = split_content_line(line) else {
        return;
    };
    if prop_name.len() > 32 {
        return;
    }

    match prop_name.to_ascii_uppercase().as_str() {
        "UID" => task.id = sanitize_single_line(value.trim(), 256),
        "SUMMARY" => {
            let title = sanitize_single_line(&unescape_dav_text(value), 512);
            if !title.is_empty() {
                task.title = title;
            }
        }
        "DESCRIPTION" => {
            let desc = sanitize_text(&unescape_dav_text(value), max_body_chars);
            if !desc.is_empty() {
                task.notes = Some(desc);
            }
        }
        "STATUS" => {
            let status = sanitize_single_line(value.trim(), 64);
            if !status.is_empty() {
                task.status = Some(status);
            }
        }
        "DUE" => {
            let (formatted, _) = format_ical_datetime(value, &params);
            if !formatted.is_empty() {
                task.due = Some(formatted);
            }
        }
        "COMPLETED" => {
            let (formatted, _) = format_ical_datetime(value, &params);
            if !formatted.is_empty() {
                task.completed = Some(formatted);
            }
        }
        _ => {}
    }
}

/// Unfolds RFC 5545 folded lines (CRLF/LF followed by a single space or horizontal tab).
#[must_use]
pub fn unfold_ical_lines(raw: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for_each_unfolded_line(raw, |line| lines.push(line.to_string()));
    lines
}

fn format_ical_datetime(raw: &str, params: &[&str]) -> (String, bool) {
    let v = raw.trim();
    let is_date_param =
        find_param(params, "VALUE").is_some_and(|val| val.eq_ignore_ascii_case("DATE"));

    if v.len() == 8 && v.bytes().all(|b| b.is_ascii_digit()) {
        return (format!("{}-{}-{}", &v[0..4], &v[4..6], &v[6..8]), true);
    }

    let bytes = v.as_bytes();
    let is_utc = bytes.len() == 16 && matches!(bytes[15], b'Z' | b'z');
    if (bytes.len() == 15 || is_utc)
        && matches!(bytes[8], b'T' | b't')
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[9..15].iter().all(u8::is_ascii_digit)
    {
        let base = format!(
            "{}-{}-{}T{}:{}:{}",
            &v[0..4],
            &v[4..6],
            &v[6..8],
            &v[9..11],
            &v[11..13],
            &v[13..15]
        );
        if is_utc {
            return (format!("{base}Z"), is_date_param);
        }
        let tzid = find_param(params, "TZID")
            .map(|tz| sanitize_single_line(tz, 128))
            .filter(|tz| !tz.is_empty());
        if let Some(tz) = tzid {
            return (format!("{base} [{tz}]"), is_date_param);
        }
        return (base, is_date_param);
    }

    (sanitize_single_line(v, 128), is_date_param)
}

fn format_ical_person(raw: &str, params: &[&str]) -> Option<String> {
    let trimmed = raw.trim();
    let raw_addr = strip_prefix_ignore_ascii_case(trimmed, "mailto:").unwrap_or(trimmed);
    let addr = sanitize_single_line(raw_addr, 256);
    let cn = find_param(params, "CN")
        .map(|name| sanitize_single_line(name, 256))
        .filter(|name| !name.is_empty());

    let formatted = match cn {
        Some(name) if !addr.is_empty() && !name.eq_ignore_ascii_case(&addr) => {
            sanitize_single_line(&format!("{name} <{addr}>"), 256)
        }
        Some(name) if addr.is_empty() => name,
        _ => addr,
    };
    (!formatted.is_empty()).then_some(formatted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_and_bounds_calendar_and_list_ids_and_respects_max_items() {
        let dirty_id = format!("cal\u{E0049}\u{202E}\n{}", "a".repeat(MAX_HREF_BYTES + 200));
        let ics = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:e1\nEND:VEVENT\nBEGIN:VEVENT\nUID:e2\nEND:VEVENT\n\
                   BEGIN:VTODO\nUID:t1\nEND:VTODO\nBEGIN:VTODO\nUID:t2\nEND:VTODO\nEND:VCALENDAR\n";

        let events = parse_vevents_bounded(ics, &dirty_id, 256, 1);
        assert_eq!(events.len(), 1);
        assert!(!events[0].calendar_id.contains('\u{E0049}'));
        assert!(!events[0].calendar_id.contains('\u{202E}'));
        assert!(!events[0].calendar_id.contains('\n'));
        assert!(events[0].calendar_id.ends_with(&format!(
            "[... truncated at {MAX_HREF_BYTES} characters ...]"
        )));

        let todos = parse_vtodos_bounded(ics, &dirty_id, 256, 1);
        assert_eq!(todos.len(), 1);
        assert!(!todos[0].list_id.contains('\u{E0049}'));
        assert!(!todos[0].list_id.contains('\n'));
        assert!(todos[0].list_id.ends_with(&format!(
            "[... truncated at {MAX_HREF_BYTES} characters ...]"
        )));
    }
}
