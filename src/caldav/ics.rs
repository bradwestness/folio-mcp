//! Pure-Rust iCalendar (`VCALENDAR` / `VEVENT` / `VTODO`) line unfolder and parser.

use crate::model::{CalendarEvent, TaskItem};
use crate::sanitize::{sanitize_single_line, sanitize_text};
use crate::webdav::MAX_HREF_BYTES;
use crate::webdav::content_line::{
    find_param, for_each_unfolded_line, split_content_line, starts_with_ignore_ascii_case,
    strip_prefix_ignore_ascii_case, unescape_dav_text,
};

const MAX_PARSED_COMPONENTS: usize = 4_096;
const MAX_EVENT_ATTENDEES: usize = 64;

/// Parses all `VEVENT` components from an iCalendar payload.
#[must_use]
pub fn parse_vevents(ics: &str, calendar_id: &str, max_body_chars: usize) -> Vec<CalendarEvent> {
    parse_vevents_bounded(ics, calendar_id, max_body_chars, MAX_PARSED_COMPONENTS)
}

/// Parses up to `max_items` `VEVENT` components (clamped to `MAX_PARSED_COMPONENTS`).
#[must_use]
pub(crate) fn parse_vevents_bounded(
    ics: &str,
    calendar_id: &str,
    max_body_chars: usize,
    max_items: usize,
) -> Vec<CalendarEvent> {
    let cap = max_items.min(MAX_PARSED_COMPONENTS);
    if cap == 0 {
        return Vec::new();
    }
    let safe_calendar_id = sanitize_single_line(calendar_id, MAX_HREF_BYTES);
    let mut events = Vec::new();
    let mut current: Option<CalendarEvent> = None;
    let mut depth = 0usize;

    for_each_unfolded_line(ics, |line| {
        if events.len() >= cap {
            return;
        }
        if current.is_none() && line.eq_ignore_ascii_case("BEGIN:VEVENT") {
            current = Some(CalendarEvent {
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
            });
            depth = 1;
            return;
        }
        if let Some(ref mut ev) = current {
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
                apply_event_property(ev, line, max_body_chars);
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

fn apply_event_property(ev: &mut CalendarEvent, line: &str, max_body_chars: usize) {
    let Some((prop_name, params, value)) = split_content_line(line) else {
        return;
    };
    if prop_name.len() > 32 {
        return;
    }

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
        }
        "DTEND" => {
            let (formatted, _) = format_ical_datetime(value, &params);
            if !formatted.is_empty() {
                ev.end = Some(formatted);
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
    let tzid = find_param(params, "TZID")
        .map(|tz| sanitize_single_line(tz, 128))
        .filter(|tz| !tz.is_empty());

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
    use std::fmt::Write as _;

    use super::*;

    #[test]
    fn parses_folded_vevent_and_valarm_safely() {
        let ics = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:evt-123\r\n\
SUMMARY:Design Review\\, Part 1\r\n\
DTSTART;TZID=America/Chicago:20261208T093000\r\n\
DTEND;TZID=America/Chicago:20261208T103000\r\n\
DESCRIPTION:Agenda line 1\\n\r\n continued line 2\r\n\
ORGANIZER;CN=\"Alice Smith\":mailto:alice@example.com\r\n\
ATTENDEE;CN=Bob:mailto:bob@example.com\r\n\
BEGIN:VALARM\r\n\
DESCRIPTION:Alarm text should not overwrite event description\r\n\
END:VALARM\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

        let events = parse_vevents(ics, "cal-1", 4096);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.uid, "evt-123");
        assert_eq!(ev.summary, "Design Review, Part 1");
        assert_eq!(
            ev.start.as_deref(),
            Some("2026-12-08T09:30:00 [America/Chicago]")
        );
        assert!(!ev.all_day);
        assert_eq!(
            ev.description.as_deref(),
            Some("Agenda line 1\ncontinued line 2")
        );
        assert_eq!(
            ev.organizer.as_deref(),
            Some("Alice Smith <alice@example.com>")
        );
        assert_eq!(ev.attendees, vec!["Bob <bob@example.com>"]);
    }

    #[test]
    fn parses_vtodo_task() {
        let ics = "BEGIN:VCALENDAR\nBEGIN:VTODO\nUID:todo-1\nSUMMARY:Ship folio-mcp\nSTATUS:NEEDS-ACTION\nDUE:20261209T170000Z\nEND:VTODO\nEND:VCALENDAR\n";
        let tasks = parse_vtodos(ics, "tasks-1", 4096);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].title, "Ship folio-mcp");
        assert_eq!(tasks[0].due.as_deref(), Some("2026-12-09T17:00:00Z"));
    }

    #[test]
    fn handles_malformed_multibyte_utf8_datetime_without_panicking() {
        // Byte index 8 is 'T', while byte index 4 falls inside a 2-byte UTF-8 character.
        let ics = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:bad-dt\r\nSUMMARY:Malformed\r\nDUE:aéééxTééééé\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let tasks = parse_vtodos(ics, "tasks-1", 4096);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].due.as_deref(), Some("aéééxTééééé"));
    }

    #[test]
    fn parses_quoted_colon_and_semicolon_params_and_unquotes_tzid() {
        let ics = "\u{FEFF}BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:evt-quoted\r\n\
DTSTART;TzId=\"(UTC-06:00) Central Time (US & Canada)\":20261208T093000\r\n\
DTEND;TZID=\"America/New_York\":20261208T103000\r\n\
ORGANIZER;SENT-BY=\"mailto:assistant@example.com\";Cn=\"Boss\":MailTo:boss@example.com\r\n\
ATTENDEE;CN=\"Doe; Jane\":MAILTO:jane@example.com\r\n\
DESCRIPTION;ALTREP=\"https://example.com/agenda\":Kickoff meeting\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

        let events = parse_vevents(ics, "cal-1", 4096);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(
            ev.start.as_deref(),
            Some("2026-12-08T09:30:00 [(UTC-06:00) Central Time (US & Canada)]")
        );
        assert_eq!(
            ev.end.as_deref(),
            Some("2026-12-08T10:30:00 [America/New_York]")
        );
        assert_eq!(ev.organizer.as_deref(), Some("Boss <boss@example.com>"));
        assert_eq!(ev.attendees, vec!["Doe; Jane <jane@example.com>"]);
        assert_eq!(ev.description.as_deref(), Some("Kickoff meeting"));
    }

    #[test]
    fn sanitizes_and_bounds_ics_metadata_and_caps_attendees() {
        let mut ics = String::from(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n\
             UID:uid\u{E0049}\u{202E}123\r\n\
             SUMMARY:\u{200B}\u{E0049}\r\n\
             STATUS:CONFIRMED\u{202E}\r\n\
             RRULE:FREQ=DAILY\u{200B}\r\n\
             DTSTART;TZID=UTC\u{E0049}:20261208T093000\r\n\
             DTEND:bad\u{202E}date\r\n\
             ORGANIZER;CN=\"Org\u{E0049}\":mailto:org@example.com\r\n",
        );
        for i in 0..100 {
            let _ = write!(
                ics,
                "ATTENDEE;CN=\"User {i}\u{200B}\":mailto:u{i}@example.com\r\n"
            );
        }
        ics.push_str("END:VEVENT\r\nEND:VCALENDAR\r\n");

        let events = parse_vevents(&ics, "cal-1", 4096);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.uid, "uid123");
        assert_eq!(ev.summary, "(untitled event)");
        assert_eq!(ev.status.as_deref(), Some("CONFIRMED"));
        assert_eq!(ev.recurrence_rule.as_deref(), Some("FREQ=DAILY"));
        assert_eq!(ev.start.as_deref(), Some("2026-12-08T09:30:00 [UTC]"));
        assert_eq!(ev.end.as_deref(), Some("baddate"));
        assert_eq!(ev.organizer.as_deref(), Some("Org <org@example.com>"));
        assert_eq!(ev.attendees.len(), MAX_EVENT_ATTENDEES);
        assert!(ev.attendees.iter().all(|a| !a.contains('\u{200B}')));
    }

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
