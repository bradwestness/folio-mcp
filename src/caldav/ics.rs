//! Pure-Rust iCalendar (`VCALENDAR` / `VEVENT` / `VTODO`) line unfolder and parser.

use crate::model::{CalendarEvent, TaskItem};
use crate::sanitize::sanitize_text;

/// Parses all `VEVENT` components from an iCalendar payload.
#[must_use]
pub fn parse_vevents(ics: &str, calendar_id: &str, max_body_chars: usize) -> Vec<CalendarEvent> {
    let lines = unfold_ical_lines(ics);
    let mut events = Vec::new();
    let mut current: Option<CalendarEvent> = None;
    let mut depth = 0usize;

    for line in lines {
        if line.eq_ignore_ascii_case("BEGIN:VEVENT") {
            current = Some(CalendarEvent {
                uid: String::new(),
                calendar_id: calendar_id.to_string(),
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
            continue;
        }
        if let Some(ref mut ev) = current {
            if line.to_ascii_uppercase().starts_with("BEGIN:") {
                depth += 1;
                continue;
            }
            if line.eq_ignore_ascii_case("END:VEVENT") && depth == 1 {
                if let Some(done) = current.take() {
                    events.push(done);
                }
                depth = 0;
                continue;
            }
            if line.to_ascii_uppercase().starts_with("END:") {
                depth = depth.saturating_sub(1);
                continue;
            }
            if depth == 1 {
                apply_event_property(ev, &line, max_body_chars);
            }
        }
    }

    events
}

/// Parses all `VTODO` components from an iCalendar payload.
#[must_use]
pub fn parse_vtodos(ics: &str, list_id: &str, max_body_chars: usize) -> Vec<TaskItem> {
    let lines = unfold_ical_lines(ics);
    let mut tasks = Vec::new();
    let mut current: Option<TaskItem> = None;
    let mut depth = 0usize;

    for line in lines {
        if line.eq_ignore_ascii_case("BEGIN:VTODO") {
            current = Some(TaskItem {
                id: String::new(),
                list_id: list_id.to_string(),
                title: "(untitled task)".to_string(),
                notes: None,
                status: None,
                due: None,
                completed: None,
            });
            depth = 1;
            continue;
        }
        if let Some(ref mut task) = current {
            if line.to_ascii_uppercase().starts_with("BEGIN:") {
                depth += 1;
                continue;
            }
            if line.eq_ignore_ascii_case("END:VTODO") && depth == 1 {
                if let Some(done) = current.take() {
                    tasks.push(done);
                }
                depth = 0;
                continue;
            }
            if line.to_ascii_uppercase().starts_with("END:") {
                depth = depth.saturating_sub(1);
                continue;
            }
            if depth == 1 {
                apply_todo_property(task, &line, max_body_chars);
            }
        }
    }

    tasks
}

fn apply_event_property(ev: &mut CalendarEvent, line: &str, max_body_chars: usize) {
    let Some((key_part, value)) = line.split_once(':') else {
        return;
    };
    let mut segments = key_part.split(';');
    let prop_name = segments.next().unwrap_or("").trim().to_ascii_uppercase();
    let params: Vec<&str> = segments.collect();

    match prop_name.as_str() {
        "UID" => ev.uid = value.trim().to_string(),
        "SUMMARY" => ev.summary = sanitize_text(&unescape_ical_text(value), 512),
        "LOCATION" => {
            let loc = sanitize_text(&unescape_ical_text(value), 512);
            if !loc.is_empty() {
                ev.location = Some(loc);
            }
        }
        "DESCRIPTION" => {
            let desc = sanitize_text(&unescape_ical_text(value), max_body_chars);
            if !desc.is_empty() {
                ev.description = Some(desc);
            }
        }
        "DTSTART" => {
            let (formatted, is_date) = format_ical_datetime(value, &params);
            ev.start = Some(formatted);
            ev.all_day = is_date;
        }
        "DTEND" => {
            let (formatted, _) = format_ical_datetime(value, &params);
            ev.end = Some(formatted);
        }
        "STATUS" => ev.status = Some(value.trim().to_string()),
        "RRULE" => ev.recurrence_rule = Some(value.trim().to_string()),
        "ORGANIZER" => ev.organizer = Some(format_ical_person(value, &params)),
        "ATTENDEE" => ev.attendees.push(format_ical_person(value, &params)),
        _ => {}
    }
}

fn apply_todo_property(task: &mut TaskItem, line: &str, max_body_chars: usize) {
    let Some((key_part, value)) = line.split_once(':') else {
        return;
    };
    let mut segments = key_part.split(';');
    let prop_name = segments.next().unwrap_or("").trim().to_ascii_uppercase();
    let params: Vec<&str> = segments.collect();

    match prop_name.as_str() {
        "UID" => task.id = value.trim().to_string(),
        "SUMMARY" => task.title = sanitize_text(&unescape_ical_text(value), 512),
        "DESCRIPTION" => {
            let desc = sanitize_text(&unescape_ical_text(value), max_body_chars);
            if !desc.is_empty() {
                task.notes = Some(desc);
            }
        }
        "STATUS" => task.status = Some(value.trim().to_string()),
        "DUE" => {
            let (formatted, _) = format_ical_datetime(value, &params);
            task.due = Some(formatted);
        }
        "COMPLETED" => {
            let (formatted, _) = format_ical_datetime(value, &params);
            task.completed = Some(formatted);
        }
        _ => {}
    }
}

/// Unfolds RFC 5545 folded lines (CRLF/LF followed by a single space or horizontal tab).
#[must_use]
pub fn unfold_ical_lines(raw: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for part in raw.split('\n') {
        let trimmed_cr = part.strip_suffix('\r').unwrap_or(part);
        if let Some(cont) = trimmed_cr
            .strip_prefix(' ')
            .or_else(|| trimmed_cr.strip_prefix('\t'))
        {
            if let Some(last) = lines.last_mut() {
                last.push_str(cont);
            }
        } else if !trimmed_cr.is_empty() {
            lines.push(trimmed_cr.to_string());
        }
    }
    lines
}

fn format_ical_datetime(raw: &str, params: &[&str]) -> (String, bool) {
    let v = raw.trim();
    let is_date_param = params.iter().any(|p| p.eq_ignore_ascii_case("VALUE=DATE"));
    let tzid = params
        .iter()
        .find_map(|p| p.strip_prefix("TZID=").or_else(|| p.strip_prefix("tzid=")));

    if v.len() == 8 && v.chars().all(|c| c.is_ascii_digit()) {
        return (format!("{}-{}-{}", &v[0..4], &v[4..6], &v[6..8]), true);
    }

    let bytes = v.as_bytes();
    if bytes.len() >= 15
        && bytes[8] == b'T'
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
        if v.ends_with('Z') {
            return (format!("{base}Z"), is_date_param);
        }
        if let Some(tz) = tzid {
            return (format!("{base} [{tz}]"), is_date_param);
        }
        return (base, is_date_param);
    }

    (v.to_string(), is_date_param)
}

fn format_ical_person(raw: &str, params: &[&str]) -> String {
    let addr = raw
        .trim()
        .strip_prefix("mailto:")
        .or_else(|| raw.trim().strip_prefix("MAILTO:"))
        .unwrap_or(raw.trim());
    let cn = params.iter().find_map(|p| {
        p.strip_prefix("CN=")
            .or_else(|| p.strip_prefix("cn="))
            .map(|s| s.trim_matches('"'))
    });
    match cn {
        Some(name) if !name.is_empty() && !name.eq_ignore_ascii_case(addr) => {
            format!("{name} <{addr}>")
        }
        _ => addr.to_string(),
    }
}

fn unescape_ical_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some('\\') | None => out.push('\\'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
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
}
