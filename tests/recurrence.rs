//! Unit and wiremock integration tests for RFC 5545 iCalendar parsing and recurrence expansion
//! (`RRULE`, `RDATE`, `EXDATE`, `RECURRENCE-ID`, `DURATION`, and DST timezone handling).

use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use folio_mcp::caldav;
use folio_mcp::caldav::ics::{expand_vevents_in_window, parse_vevents, parse_vtodos};
use folio_mcp::model::{AuthMethod, HttpEndpoint};
use folio_mcp::sanitize::SecretString;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn utc(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .expect("valid rfc3339")
        .with_timezone(&Utc)
}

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
fn parses_vtodo_and_malformed_multibyte_datetime_and_quoted_params() {
    let ics = "BEGIN:VCALENDAR\nBEGIN:VTODO\nUID:todo-1\nSUMMARY:Ship folio-mcp\nSTATUS:NEEDS-ACTION\nDUE:20261209T170000Z\nEND:VTODO\nBEGIN:VTODO\nUID:bad-dt\nSUMMARY:Malformed\nDUE:aéééxTééééé\nEND:VTODO\nEND:VCALENDAR\n";
    let tasks = parse_vtodos(ics, "tasks-1", 4096);
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0].due.as_deref(), Some("2026-12-09T17:00:00Z"));
    assert_eq!(tasks[1].due.as_deref(), Some("aéééxTééééé"));

    let quoted = "\u{FEFF}BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:evt-quoted\r\n\
DTSTART;TzId=\"(UTC-06:00) Central Time (US & Canada)\":20261208T093000\r\n\
DTEND;TZID=\"America/New_York\":20261208T103000\r\n\
ORGANIZER;SENT-BY=\"mailto:assistant@example.com\";Cn=\"Boss\":MailTo:boss@example.com\r\n\
ATTENDEE;CN=\"Doe; Jane\":MAILTO:jane@example.com\r\n\
DESCRIPTION;ALTREP=\"https://example.com/agenda\":Kickoff meeting\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let events = parse_vevents(quoted, "cal-1", 4096);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].start.as_deref(),
        Some("2026-12-08T09:30:00 [(UTC-06:00) Central Time (US & Canada)]")
    );
    assert_eq!(
        events[0].organizer.as_deref(),
        Some("Boss <boss@example.com>")
    );
    assert_eq!(events[0].attendees, vec!["Doe; Jane <jane@example.com>"]);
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
    assert_eq!(ev.attendees.len(), 64);
    assert!(ev.attendees.iter().all(|a| !a.contains('\u{200B}')));
}

#[test]
fn expands_daily_with_interval_count_and_until() {
    let ics_count = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:daily-count\r\n\
SUMMARY:Standup\r\n\
DTSTART:20261201T150000Z\r\n\
DURATION:PT15M\r\n\
RRULE:FREQ=DAILY;INTERVAL=2;COUNT=4\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let events = expand_vevents_in_window(
        ics_count,
        "cal",
        utc("2026-12-01T00:00:00Z"),
        utc("2026-12-31T00:00:00Z"),
        4096,
        100,
    );
    let starts: Vec<&str> = events.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(
        starts,
        vec![
            "2026-12-01T15:00:00Z",
            "2026-12-03T15:00:00Z",
            "2026-12-05T15:00:00Z",
            "2026-12-07T15:00:00Z",
        ]
    );
    assert_eq!(events[0].end.as_deref(), Some("2026-12-01T15:15:00Z"));
    assert_eq!(
        events[0].recurrence_id.as_deref(),
        Some("2026-12-01T15:00:00Z")
    );

    let ics_until = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:daily-until\r\n\
SUMMARY:Check-in\r\n\
DTSTART:20261201T150000Z\r\n\
DTEND:20261201T153000Z\r\n\
RRULE:FREQ=DAILY;UNTIL=20261203T150000Z\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let until_events = expand_vevents_in_window(
        ics_until,
        "cal",
        utc("2026-12-01T00:00:00Z"),
        utc("2026-12-10T00:00:00Z"),
        4096,
        100,
    );
    assert_eq!(until_events.len(), 3);
}

#[test]
fn expands_weekly_with_byday_interval_and_wkst() {
    // 2026-12-06 is Sunday; with WKST=SU, Sun Dec 6 & Mon Dec 7 are in the SAME week,
    // so INTERVAL=2 jumps to Sun Dec 20 & Mon Dec 21.
    // With WKST=MO, Sun Dec 6 is end of week 1, Mon Dec 7 is week 2 (skipped),
    // so next occurrences are Mon Dec 14 & Sun Dec 20.
    let ics_su = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:wkst-su\r\n\
SUMMARY:Biweekly SU\r\n\
DTSTART;VALUE=DATE:20261206\r\n\
RRULE:FREQ=WEEKLY;INTERVAL=2;WKST=SU;BYDAY=SU,MO\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let ev_su = expand_vevents_in_window(
        ics_su,
        "cal",
        utc("2026-12-06T00:00:00Z"),
        utc("2026-12-25T00:00:00Z"),
        4096,
        100,
    );
    let su_dates: Vec<&str> = ev_su.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(
        su_dates,
        vec!["2026-12-06", "2026-12-07", "2026-12-20", "2026-12-21"]
    );
    assert!(ev_su.iter().all(|e| e.all_day));

    let ics_mo = ics_su.replace("WKST=SU", "WKST=MO");
    let ev_mo = expand_vevents_in_window(
        &ics_mo,
        "cal",
        utc("2026-12-06T00:00:00Z"),
        utc("2026-12-25T00:00:00Z"),
        4096,
        100,
    );
    let mo_dates: Vec<&str> = ev_mo.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(mo_dates, vec!["2026-12-06", "2026-12-14", "2026-12-20"]);
}

#[test]
fn expands_monthly_byday_ordinals_monthday_skip_and_bysetpos() {
    // 1. Last Friday of the month (-1FR)
    let ics_last_fri = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:last-fri\r\n\
SUMMARY:Retro\r\n\
DTSTART:20260130T160000Z\r\n\
DTEND:20260130T170000Z\r\n\
RRULE:FREQ=MONTHLY;BYDAY=-1FR\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let fridays = expand_vevents_in_window(
        ics_last_fri,
        "cal",
        utc("2026-01-01T00:00:00Z"),
        utc("2026-05-01T00:00:00Z"),
        4096,
        100,
    );
    let fri_starts: Vec<&str> = fridays.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(
        fri_starts,
        vec![
            "2026-01-30T16:00:00Z",
            "2026-02-27T16:00:00Z",
            "2026-03-27T16:00:00Z",
            "2026-04-24T16:00:00Z",
        ]
    );

    // 2. Monthly on the 31st skips Feb and Apr cleanly per RFC 5545 §3.3.10.
    let ics_31 = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:day-31\r\n\
SUMMARY:Month End\r\n\
DTSTART;VALUE=DATE:20260131\r\n\
RRULE:FREQ=MONTHLY\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let d31 = expand_vevents_in_window(
        ics_31,
        "cal",
        utc("2026-01-01T00:00:00Z"),
        utc("2026-06-01T00:00:00Z"),
        4096,
        100,
    );
    let d31_starts: Vec<&str> = d31.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(d31_starts, vec!["2026-01-31", "2026-03-31", "2026-05-31"]);

    // 3. Last weekday of the month using BYSETPOS=-1 (May 2026 ends on Sunday May 31 -> Fri May 29).
    let ics_bysetpos = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:last-weekday\r\n\
SUMMARY:Payroll\r\n\
DTSTART;VALUE=DATE:20260529\r\n\
RRULE:FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let payroll = expand_vevents_in_window(
        ics_bysetpos,
        "cal",
        utc("2026-05-01T00:00:00Z"),
        utc("2026-07-01T00:00:00Z"),
        4096,
        100,
    );
    let payroll_starts: Vec<&str> = payroll.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(payroll_starts, vec!["2026-05-29", "2026-06-30"]);
}

#[test]
fn expands_yearly_leap_day_and_us_thanksgiving() {
    let ics = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:thanksgiving\r\n\
SUMMARY:Thanksgiving\r\n\
DTSTART;VALUE=DATE:20241128\r\n\
RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=4TH\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:leap\r\n\
SUMMARY:Leap Day\r\n\
DTSTART;VALUE=DATE:20240229\r\n\
RRULE:FREQ=YEARLY\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let events = expand_vevents_in_window(
        ics,
        "cal",
        utc("2024-01-01T00:00:00Z"),
        utc("2029-01-01T00:00:00Z"),
        4096,
        100,
    );
    let tg: Vec<&str> = events
        .iter()
        .filter(|e| e.uid == "thanksgiving")
        .filter_map(|e| e.start.as_deref())
        .collect();
    assert_eq!(
        tg,
        vec![
            "2024-11-28",
            "2025-11-27",
            "2026-11-26",
            "2027-11-25",
            "2028-11-23",
        ]
    );
    let leap: Vec<&str> = events
        .iter()
        .filter(|e| e.uid == "leap")
        .filter_map(|e| e.start.as_deref())
        .collect();
    assert_eq!(leap, vec!["2024-02-29", "2028-02-29"]);
}

#[test]
fn preserves_wall_clock_time_across_dst_transitions() {
    // America/Chicago springs forward on 2026-03-08 (CST UTC-6 -> CDT UTC-5).
    // A weekly 09:30 AM Chicago meeting on Mondays:
    // - 2026-03-02 09:30 CST = 15:30Z
    // - 2026-03-09 09:30 CDT = 14:30Z (still 09:30 local!)
    let ics = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:dst-weekly\r\n\
SUMMARY:Monday Sync\r\n\
DTSTART;TZID=America/Chicago:20260302T093000\r\n\
DTEND;TZID=America/Chicago:20260302T100000\r\n\
RRULE:FREQ=WEEKLY\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    // Window starts at 2026-03-09T14:00:00Z and ends at 2026-03-09T15:00:00Z:
    // Only hits if 2026-03-09 09:30 AM shifted to 14:30Z (CDT) rather than staying at 15:30Z (CST)!
    let events = expand_vevents_in_window(
        ics,
        "cal",
        utc("2026-03-09T14:00:00Z"),
        utc("2026-03-09T15:00:00Z"),
        4096,
        100,
    );
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].start.as_deref(),
        Some("2026-03-09T09:30:00 [America/Chicago]")
    );
    assert_eq!(
        events[0].end.as_deref(),
        Some("2026-03-09T10:00:00 [America/Chicago]")
    );
}

#[test]
fn applies_exdate_rdate_and_recurrence_id_overrides() {
    // Weekly Mon/Wed/Fri standup at 09:30 America/Chicago (15:30Z in Dec):
    // - Mon Dec 7 (included)
    // - Wed Dec 9 (excluded via UTC EXDATE 20261209T153000Z!)
    // - Fri Dec 11 (overridden via RECURRENCE-ID -> moved to Thu Dec 10 11:00 Chicago with new summary)
    // - Mon Dec 14 (overridden via RECURRENCE-ID -> moved OUTSIDE window to Dec 28, suppressing Dec 14!)
    // - Extra RDATE on Tue Dec 8 at 14:00 Chicago!
    let ics = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:team-standup\r\n\
SUMMARY:Team Standup\r\n\
DTSTART;TZID=America/Chicago:20261207T093000\r\n\
DTEND;TZID=America/Chicago:20261207T094500\r\n\
RRULE:FREQ=WEEKLY;BYDAY=MO,WE,FR\r\n\
EXDATE:20261209T153000Z\r\n\
RDATE;TZID=America/Chicago:20261208T140000\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:team-standup\r\n\
RECURRENCE-ID;TZID=America/Chicago:20261211T093000\r\n\
SUMMARY:Team Standup (Moved to Thu)\r\n\
DTSTART;TZID=America/Chicago:20261210T110000\r\n\
DTEND;TZID=America/Chicago:20261210T113000\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:team-standup\r\n\
RECURRENCE-ID;TZID=America/Chicago:20261214T093000\r\n\
SUMMARY:Team Standup (Pushed Out)\r\n\
DTSTART;TZID=America/Chicago:20261228T093000\r\n\
DTEND;TZID=America/Chicago:20261228T094500\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let mut events = expand_vevents_in_window(
        ics,
        "cal",
        utc("2026-12-07T00:00:00Z"),
        utc("2026-12-15T00:00:00Z"),
        4096,
        100,
    );
    events.sort_by(|a, b| a.start.cmp(&b.start));

    assert_eq!(events.len(), 3);
    assert_eq!(
        events[0].start.as_deref(),
        Some("2026-12-07T09:30:00 [America/Chicago]")
    );
    assert_eq!(events[0].summary, "Team Standup");

    assert_eq!(
        events[1].start.as_deref(),
        Some("2026-12-08T14:00:00 [America/Chicago]")
    );
    assert_eq!(events[1].summary, "Team Standup");

    assert_eq!(
        events[2].start.as_deref(),
        Some("2026-12-10T11:00:00 [America/Chicago]")
    );
    assert_eq!(events[2].summary, "Team Standup (Moved to Thu)");
    assert_eq!(
        events[2].recurrence_id.as_deref(),
        Some("2026-12-11T09:30:00 [America/Chicago]")
    );
}

#[test]
fn fast_forwards_multi_year_series_and_handles_overlapping_and_malformed_rules() {
    // 1. Multi-year daily series starting in year 0001 must expand instantaneously via fast-forward.
    let ancient = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:ancient-daily\r\n\
SUMMARY:Ancient Daily\r\n\
DTSTART:00010101T120000Z\r\n\
DTEND:00010101T130000Z\r\n\
RRULE:FREQ=DAILY\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let ev = expand_vevents_in_window(
        ancient,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-10T00:00:00Z"),
        4096,
        100,
    );
    let starts: Vec<&str> = ev.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(starts, vec!["2026-12-08T12:00:00Z", "2026-12-09T12:00:00Z"]);

    // 2. Event starting BEFORE window_start that spans across window_start is included.
    let overlap = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:multi-day\r\n\
SUMMARY:Conference\r\n\
DTSTART:20261207T180000Z\r\n\
DURATION:P2D\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let ov = expand_vevents_in_window(
        overlap,
        "cal",
        utc("2026-12-08T12:00:00Z"),
        utc("2026-12-09T00:00:00Z"),
        4096,
        100,
    );
    assert_eq!(ov.len(), 1);
    assert_eq!(ov[0].start.as_deref(), Some("2026-12-07T18:00:00Z"));
    assert_eq!(ov[0].end.as_deref(), Some("2026-12-09T18:00:00Z"));

    // 3. Unsupported RRULE (FREQ=HOURLY or COUNT+UNTIL) fails closed to master only without panicking.
    let unsupported = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:bad-rrule\r\n\
SUMMARY:Unsupported\r\n\
DTSTART:20261208T100000Z\r\n\
DTEND:20261208T110000Z\r\n\
RRULE:FREQ=HOURLY;INTERVAL=1\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let bad = expand_vevents_in_window(
        unsupported,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-09T00:00:00Z"),
        4096,
        100,
    );
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0].uid, "bad-rrule");
}

#[tokio::test]
async fn caldav_list_events_expands_recurring_series_and_sorts_across_timezones() {
    let server = MockServer::start().await;

    // Two events on 2026-12-08:
    // - 14:00Z (UTC)
    // - 09:30 America/Chicago (15:30Z — lexically BEFORE "14:00", chronologically AFTER!)
    // Plus a recurring weekly series started in 2025 with an EXDATE and an override!
    let report_body = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:response>
        <D:href>/cal/primary/recurring.ics</D:href>
        <D:propstat>
          <D:prop>
            <C:calendar-data>BEGIN:VCALENDAR
BEGIN:VEVENT
UID:weekly-chicago
SUMMARY:Weekly Chicago Sync
DTSTART;TZID=America/Chicago:20250106T093000
DTEND;TZID=America/Chicago:20250106T100000
RRULE:FREQ=WEEKLY;BYDAY=TU,TH
EXDATE;TZID=America/Chicago:20261210T093000
END:VEVENT
END:VCALENDAR</C:calendar-data>
          </D:prop>
        </D:propstat>
      </D:response>
      <D:response>
        <D:href>/cal/primary/utc-oneoff.ics</D:href>
        <D:propstat>
          <D:prop>
            <C:calendar-data>BEGIN:VCALENDAR
BEGIN:VEVENT
UID:utc-early
SUMMARY:Earlier UTC Call
DTSTART:20261208T140000Z
DTEND:20261208T143000Z
END:VEVENT
END:VCALENDAR</C:calendar-data>
          </D:prop>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    Mock::given(method("REPORT"))
        .and(path("/cal/primary/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(report_body))
        .mount(&server)
        .await;

    let ep = HttpEndpoint {
        base_url: format!("{}/cal/primary/", server.uri()),
        auth: AuthMethod::OAuth2Bearer {
            username: "user@example.com".into(),
            access_token: SecretString::new("tok"),
        },
    };

    let events = caldav::list_events(
        &ep,
        Some("/cal/primary/"),
        Some("2026-12-08T00:00:00Z"),
        Some("2026-12-16T00:00:00Z"),
        50,
        4096,
    )
    .await
    .expect("list_events");

    // Expect:
    // 1. Tue 2026-12-08 14:00Z (utc-early)
    // 2. Tue 2026-12-08 09:30 Chicago = 15:30Z (weekly-chicago)
    //    (Thu 2026-12-10 excluded via EXDATE!)
    // 3. Tue 2026-12-15 09:30 Chicago = 15:30Z (weekly-chicago)
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].uid, "utc-early");
    assert_eq!(events[0].start.as_deref(), Some("2026-12-08T14:00:00Z"));
    assert_eq!(events[1].uid, "weekly-chicago");
    assert_eq!(
        events[1].start.as_deref(),
        Some("2026-12-08T09:30:00 [America/Chicago]")
    );
    assert_eq!(events[2].uid, "weekly-chicago");
    assert_eq!(
        events[2].start.as_deref(),
        Some("2026-12-15T09:30:00 [America/Chicago]")
    );
}

#[test]
fn rejects_non_ascii_duration_without_panicking() {
    let ics = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:dur-e-acute\r\n\
SUMMARY:Non-ASCII Unit\r\n\
DTSTART:20261208T100000Z\r\n\
DURATION:P1é\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:dur-emoji\r\n\
SUMMARY:Emoji Unit\r\n\
DTSTART:20261208T110000Z\r\n\
DURATION:PT2🔥\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:dur-micro\r\n\
SUMMARY:Micro Unit\r\n\
DTSTART:20261208T120000Z\r\n\
DURATION:PT5µs\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let events = expand_vevents_in_window(
        ics,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-09T00:00:00Z"),
        4096,
        10,
    );
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e.end.is_none()));
}

#[test]
fn this_and_future_override_projects_delta_and_expands_restarted_rrule() {
    // 1. Form B (no RRULE on THISANDFUTURE override): shifts time +30m and updates summary.
    let ics_delta = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:standup\r\n\
SUMMARY:Old Standup\r\n\
DTSTART:20261207T093000Z\r\n\
DTEND:20261207T100000Z\r\n\
RRULE:FREQ=WEEKLY\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:standup\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE:20261214T093000Z\r\n\
SUMMARY:New Standup\r\n\
DTSTART:20261214T100000Z\r\n\
DTEND:20261214T103000Z\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    // Querying strictly after Dec 14 must still emit the Dec 21 occurrence with updated time/title.
    let future_only = expand_vevents_in_window(
        ics_delta,
        "cal",
        utc("2026-12-21T00:00:00Z"),
        utc("2026-12-28T00:00:00Z"),
        4096,
        10,
    );
    assert_eq!(future_only.len(), 1);
    assert_eq!(future_only[0].summary, "New Standup");
    assert_eq!(
        future_only[0].start.as_deref(),
        Some("2026-12-21T10:00:00Z")
    );
    assert_eq!(future_only[0].end.as_deref(), Some("2026-12-21T10:30:00Z"));

    // Querying across the boundary keeps Dec 7 unchanged and shifts Dec 14 & Dec 21.
    let across = expand_vevents_in_window(
        ics_delta,
        "cal",
        utc("2026-12-07T00:00:00Z"),
        utc("2026-12-22T00:00:00Z"),
        4096,
        10,
    );
    let summary_starts: Vec<(&str, Option<&str>)> = across
        .iter()
        .map(|e| (e.summary.as_str(), e.start.as_deref()))
        .collect();
    assert_eq!(
        summary_starts,
        vec![
            ("Old Standup", Some("2026-12-07T09:30:00Z")),
            ("New Standup", Some("2026-12-14T10:00:00Z")),
            ("New Standup", Some("2026-12-21T10:00:00Z")),
        ]
    );

    // 2. Form A (THISANDFUTURE override with its own RRULE): restarts the series on Tuesdays.
    let ics_rrule = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:standup-rrule\r\n\
SUMMARY:Monday Standup\r\n\
DTSTART:20261207T093000Z\r\n\
DTEND:20261207T100000Z\r\n\
RRULE:FREQ=WEEKLY\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:standup-rrule\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE:20261214T093000Z\r\n\
SUMMARY:Tuesday Standup\r\n\
DTSTART:20261215T110000Z\r\n\
DTEND:20261215T113000Z\r\n\
RRULE:FREQ=WEEKLY\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let restarted = expand_vevents_in_window(
        ics_rrule,
        "cal",
        utc("2026-12-07T00:00:00Z"),
        utc("2026-12-25T00:00:00Z"),
        4096,
        10,
    );
    let restarted_pairs: Vec<(&str, Option<&str>)> = restarted
        .iter()
        .map(|e| (e.summary.as_str(), e.start.as_deref()))
        .collect();
    assert_eq!(
        restarted_pairs,
        vec![
            ("Monday Standup", Some("2026-12-07T09:30:00Z")),
            ("Tuesday Standup", Some("2026-12-15T11:00:00Z")),
            ("Tuesday Standup", Some("2026-12-22T11:00:00Z")),
        ]
    );
}

#[test]
fn dst_fallback_window_intersection_preserves_post_transition_end() {
    // 2026-11-01 in America/Chicago repeats 01:00-02:00 (CDT UTC-5 -> CST UTC-6).
    // 01:30 CDT = 06:30Z; +1h = 07:30Z (01:30 CST). Query [07:00Z, 08:00Z) must match!
    let ics = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:fallback-1h\r\n\
SUMMARY:Fallback 1h\r\n\
DTSTART;TZID=America/Chicago:20261031T013000\r\n\
DTEND;TZID=America/Chicago:20261031T023000\r\n\
RRULE:FREQ=DAILY;COUNT=2\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:fallback-30m\r\n\
SUMMARY:Fallback 30m\r\n\
DTSTART;TZID=America/Chicago:20261031T014500\r\n\
DURATION:PT30M\r\n\
RRULE:FREQ=DAILY;COUNT=2\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:fallback-2h\r\n\
SUMMARY:Fallback 2h\r\n\
DTSTART;TZID=America/Chicago:20261031T003000\r\n\
DURATION:PT2H\r\n\
RRULE:FREQ=DAILY;COUNT=2\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let events = expand_vevents_in_window(
        ics,
        "cal",
        utc("2026-11-01T07:00:00Z"),
        utc("2026-11-01T08:00:00Z"),
        4096,
        10,
    );
    let uids: Vec<&str> = events.iter().map(|e| e.uid.as_str()).collect();
    assert_eq!(uids, vec!["fallback-2h", "fallback-1h", "fallback-30m"]);
}

#[test]
fn dst_spring_forward_skips_nonexistent_rrule_and_uses_pre_gap_offset_for_explicit_dtstart() {
    // 1. RFC 5545 §3.3.10: 2026-03-08T02:30:00 does not exist in America/Chicago (skips 02:00->03:00).
    // Must be skipped AND must NOT consume a COUNT=3 slot -> Mar 7, Mar 9, Mar 10.
    let ics_rrule = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:spring-gap-rrule\r\n\
SUMMARY:Early Job\r\n\
DTSTART;TZID=America/Chicago:20260307T023000\r\n\
DURATION:PT30M\r\n\
RRULE:FREQ=DAILY;COUNT=3\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let rrule_events = expand_vevents_in_window(
        ics_rrule,
        "cal",
        utc("2026-03-07T00:00:00Z"),
        utc("2026-03-12T00:00:00Z"),
        4096,
        10,
    );
    let starts: Vec<&str> = rrule_events
        .iter()
        .filter_map(|e| e.start.as_deref())
        .collect();
    assert_eq!(
        starts,
        vec![
            "2026-03-07T02:30:00 [America/Chicago]",
            "2026-03-09T02:30:00 [America/Chicago]",
            "2026-03-10T02:30:00 [America/Chicago]",
        ]
    );

    // 2. RFC 5545 §3.3.5: Explicit DTSTART 02:30 in spring-forward gap uses pre-gap offset (UTC-6)
    // -> 08:30Z (03:30 CDT), NOT 08:00Z. And 02:15 / 02:30 / 02:45 remain distinct.
    let ics_explicit = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:explicit-gap\r\n\
SUMMARY:Gap Event\r\n\
DTSTART;TZID=America/Chicago:20260308T023000\r\n\
DURATION:PT15M\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let before = expand_vevents_in_window(
        ics_explicit,
        "cal",
        utc("2026-03-08T08:00:00Z"),
        utc("2026-03-08T08:30:00Z"),
        4096,
        10,
    );
    assert_eq!(before.len(), 0);
    let at_pre_gap = expand_vevents_in_window(
        ics_explicit,
        "cal",
        utc("2026-03-08T08:30:00Z"),
        utc("2026-03-08T08:45:00Z"),
        4096,
        10,
    );
    assert_eq!(at_pre_gap.len(), 1);
}

#[test]
fn zoned_utc_plus_exdate_matches_all_day_local_date_and_floating_exdate_matches_zoned() {
    // Europe/Berlin 2026-12-09T00:00:00 is 2026-12-08T23:00:00Z; must exclude Dec 9, NOT Dec 8!
    let ics_all_day = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:all-day-berlin\r\n\
SUMMARY:Daily All Day\r\n\
DTSTART;VALUE=DATE:20261207\r\n\
RRULE:FREQ=DAILY;COUNT=4\r\n\
EXDATE;TZID=Europe/Berlin:20261209T000000\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let all_day = expand_vevents_in_window(
        ics_all_day,
        "cal",
        utc("2026-12-07T00:00:00Z"),
        utc("2026-12-12T00:00:00Z"),
        4096,
        10,
    );
    let dates: Vec<&str> = all_day.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(dates, vec!["2026-12-07", "2026-12-08", "2026-12-10"]);

    // Floating EXDATE must exclude a zoned occurrence with the same wall-clock time.
    let ics_floating_ex = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:zoned-floating-ex\r\n\
SUMMARY:Standup\r\n\
DTSTART;TZID=America/Chicago:20261207T093000\r\n\
DURATION:PT30M\r\n\
RRULE:FREQ=DAILY;COUNT=3\r\n\
EXDATE:20261208T093000\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let zoned = expand_vevents_in_window(
        ics_floating_ex,
        "cal",
        utc("2026-12-07T00:00:00Z"),
        utc("2026-12-12T00:00:00Z"),
        4096,
        10,
    );
    let zoned_starts: Vec<&str> = zoned.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(
        zoned_starts,
        vec![
            "2026-12-07T09:30:00 [America/Chicago]",
            "2026-12-09T09:30:00 [America/Chicago]",
        ]
    );
}

#[test]
fn preserves_overrides_when_master_fills_max_items_and_fails_closed_on_prior_unsupported_rrule() {
    // 1. Master daily series would fill max_items=5 on its own, but Jan 2 override must NOT drop.
    let ics_override = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:daily-capped\r\n\
SUMMARY:Daily\r\n\
DTSTART:20260101T090000Z\r\n\
DURATION:PT30M\r\n\
RRULE:FREQ=DAILY\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:daily-capped\r\n\
RECURRENCE-ID:20260102T090000Z\r\n\
SUMMARY:Daily (Moved)\r\n\
DTSTART:20260102T140000Z\r\n\
DURATION:PT30M\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let capped = expand_vevents_in_window(
        ics_override,
        "cal",
        utc("2026-01-01T00:00:00Z"),
        utc("2026-01-31T00:00:00Z"),
        4096,
        5,
    );
    let starts: Vec<(&str, Option<&str>)> = capped
        .iter()
        .map(|e| (e.summary.as_str(), e.start.as_deref()))
        .collect();
    assert_eq!(
        starts,
        vec![
            ("Daily", Some("2026-01-01T09:00:00Z")),
            ("Daily (Moved)", Some("2026-01-02T14:00:00Z")),
            ("Daily", Some("2026-01-03T09:00:00Z")),
            ("Daily", Some("2026-01-04T09:00:00Z")),
            ("Daily", Some("2026-01-05T09:00:00Z")),
        ]
    );

    // 2. Unsupported RRULE whose DTSTART precedes the query window fails closed to unexpanded master.
    let ics_unsupported = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:byweekno-master\r\n\
SUMMARY:Annual Week 50\r\n\
DTSTART:20250101T090000Z\r\n\
DTEND:20250101T100000Z\r\n\
RRULE:FREQ=YEARLY;BYWEEKNO=50;BYDAY=TU\r\n\
EXDATE:20250101T090000Z\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:future-unsupported\r\n\
SUMMARY:Starts Later\r\n\
DTSTART:20270101T090000Z\r\n\
RRULE:FREQ=HOURLY;INTERVAL=4\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let fallback = expand_vevents_in_window(
        ics_unsupported,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-15T00:00:00Z"),
        4096,
        10,
    );
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0].uid, "byweekno-master");
    assert_eq!(fallback[0].start.as_deref(), Some("2025-01-01T09:00:00Z"));
    assert_eq!(fallback[0].recurrence_id, None);
    assert_eq!(
        fallback[0].recurrence_rule.as_deref(),
        Some("FREQ=YEARLY;BYWEEKNO=50;BYDAY=TU")
    );
}

#[test]
fn bounds_adversarial_exdate_commas_and_pathological_rrule_lists() {
    // 1. Huge EXDATE with invisible-char TZID and tens of thousands of empty commas stays linear.
    let mut ex_ics = String::from(
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:ex-dos\r\nDTSTART:20261208T100000Z\r\nEXDATE;TZID=",
    );
    for _ in 0..16_384 {
        ex_ics.push('\u{200B}');
    }
    ex_ics.push(':');
    for _ in 0..32_768 {
        ex_ics.push(',');
    }
    ex_ics.push_str("\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n");
    let ex_ev = expand_vevents_in_window(
        &ex_ics,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-09T00:00:00Z"),
        4096,
        10,
    );
    assert_eq!(ex_ev.len(), 1);

    // 2. Duplicate BYMONTH/BYDAY with impossible monthly ordinal (53MO) fails closed safely,
    // and duplicate valid BYMONTH/BYDAY still expands correctly.
    let dup_months = vec!["1"; 64].join(",");
    let dup_days = vec!["53MO"; 64].join(",");
    let mut bad_ics = String::from("BEGIN:VCALENDAR\r\n");
    for i in 0..64 {
        let _ = write!(
            bad_ics,
            "BEGIN:VEVENT\r\nUID:p-{i}\r\nDTSTART:00010101T000000Z\r\n\
             RRULE:FREQ=YEARLY;COUNT=2;BYMONTH={dup_months};BYDAY={dup_days}\r\nEND:VEVENT\r\n"
        );
    }
    bad_ics.push_str("END:VCALENDAR\r\n");
    let bad_ev = expand_vevents_in_window(
        &bad_ics,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-15T00:00:00Z"),
        4096,
        10,
    );
    assert_eq!(bad_ev.len(), 10);

    // 3. Valid duplicate BYMONTH/BYDAY deduplicates cleanly.
    let dedup_ics = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:tg-dedup\r\n\
SUMMARY:Thanksgiving\r\n\
DTSTART;VALUE=DATE:20241128\r\n\
RRULE:FREQ=YEARLY;BYMONTH=11,11,11;BYDAY=4TH,4TH\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let tg = expand_vevents_in_window(
        dedup_ics,
        "cal",
        utc("2026-01-01T00:00:00Z"),
        utc("2027-01-01T00:00:00Z"),
        4096,
        10,
    );
    assert_eq!(tg.len(), 1);
    assert_eq!(tg[0].start.as_deref(), Some("2026-11-26"));
}

#[tokio::test]
async fn list_events_does_not_drop_later_resources_when_first_series_is_long_running() {
    let server = MockServer::start().await;

    // Response 1 is a daily recurring series spanning 15 years (>5,000 occurrences > 4,096).
    // Response 2 is a one-off event on 2026-01-02. With limit=5, Response 2 MUST NOT be dropped!
    let report_body = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:response>
        <D:href>/cal/primary/daily-long.ics</D:href>
        <D:propstat>
          <D:prop>
            <C:calendar-data>BEGIN:VCALENDAR
BEGIN:VEVENT
UID:daily-long
SUMMARY:Daily Long
DTSTART:20260101T090000Z
DURATION:PT30M
RRULE:FREQ=DAILY
END:VEVENT
END:VCALENDAR</C:calendar-data>
          </D:prop>
        </D:propstat>
      </D:response>
      <D:response>
        <D:href>/cal/primary/oneoff.ics</D:href>
        <D:propstat>
          <D:prop>
            <C:calendar-data>BEGIN:VCALENDAR
BEGIN:VEVENT
UID:early-oneoff
SUMMARY:Important One-Off
DTSTART:20260102T080000Z
DURATION:PT30M
END:VEVENT
END:VCALENDAR</C:calendar-data>
          </D:prop>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    Mock::given(method("REPORT"))
        .and(path("/cal/primary/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(report_body))
        .mount(&server)
        .await;

    let ep = HttpEndpoint {
        base_url: format!("{}/cal/primary/", server.uri()),
        auth: AuthMethod::OAuth2Bearer {
            username: "user@example.com".into(),
            access_token: SecretString::new("tok"),
        },
    };

    let events = caldav::list_events(
        &ep,
        Some("/cal/primary/"),
        Some("2026-01-01T00:00:00Z"),
        Some("2040-01-01T00:00:00Z"),
        5,
        4096,
    )
    .await
    .expect("list_events");

    assert_eq!(events.len(), 5);
    let pairs: Vec<(&str, Option<&str>)> = events
        .iter()
        .map(|e| (e.uid.as_str(), e.start.as_deref()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("daily-long", Some("2026-01-01T09:00:00Z")),
            ("early-oneoff", Some("2026-01-02T08:00:00Z")),
            ("daily-long", Some("2026-01-02T09:00:00Z")),
            ("daily-long", Some("2026-01-03T09:00:00Z")),
            ("daily-long", Some("2026-01-04T09:00:00Z")),
        ]
    );
}

#[tokio::test]
async fn list_events_bounds_shared_period_budget_and_large_body_clones() {
    let server = MockServer::start().await;

    // 1. A 15-year daily series with a 32 KiB description queried with limit=1 (tests memory bound)
    // followed by 128 zero-match ancient COUNT=2 VEVENTs bounded by the shared period budget.
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">"#,
    );
    let big_desc = "x".repeat(32_768);
    let _ = write!(
        xml,
        "<D:response><D:href>/cal/p/big.ics</D:href><D:propstat><D:prop><C:calendar-data>\
         BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:big-daily\nSUMMARY:Big Daily\n\
         DTSTART:20260101T090000Z\nDURATION:PT30M\nRRULE:FREQ=DAILY\n\
         DESCRIPTION:{big_desc}\nEND:VEVENT\nEND:VCALENDAR\
         </C:calendar-data></D:prop></D:propstat></D:response>"
    );
    for i in 0..128 {
        let _ = write!(
            xml,
            "<D:response><D:href>/cal/p/z{i}.ics</D:href><D:propstat><D:prop><C:calendar-data>\
             BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:zero-{i}\nDTSTART:00010101T000000Z\n\
             RRULE:FREQ=YEARLY;COUNT=2;BYMONTH=2;BYMONTHDAY=30\nEND:VEVENT\nEND:VCALENDAR\
             </C:calendar-data></D:prop></D:propstat></D:response>"
        );
    }
    xml.push_str("</D:multistatus>");

    Mock::given(method("REPORT"))
        .and(path("/cal/p/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(xml))
        .mount(&server)
        .await;

    let ep = HttpEndpoint {
        base_url: format!("{}/cal/p/", server.uri()),
        auth: AuthMethod::OAuth2Bearer {
            username: "user@example.com".into(),
            access_token: SecretString::new("tok"),
        },
    };

    let events = caldav::list_events(
        &ep,
        Some("/cal/p/"),
        Some("2026-01-01T00:00:00Z"),
        Some("2040-01-01T00:00:00Z"),
        1,
        64_000,
    )
    .await
    .expect("list_events");

    assert_eq!(events.len(), 1);
    assert_eq!(events[0].uid, "big-daily");
    assert_eq!(events[0].start.as_deref(), Some("2026-01-01T09:00:00Z"));
}

#[test]
fn spring_forward_gap_times_remain_distinct_for_exdate_and_rdate() {
    // 02:15, 02:30, and 02:45 on 2026-03-08 in America/Chicago map to 08:15Z, 08:30Z, 08:45Z
    // under RFC 5545 §3.3.5 pre-gap offset (UTC-6), so EXDATE on 02:30 must NOT drop 02:15 or 02:45.
    let ics = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:gap-distinct\r\n\
SUMMARY:Gap Series\r\n\
DTSTART;TZID=America/Chicago:20260308T021500\r\n\
DURATION:PT10M\r\n\
RDATE;TZID=America/Chicago:20260308T023000,20260308T024500\r\n\
EXDATE;TZID=America/Chicago:20260308T023000\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let events = expand_vevents_in_window(
        ics,
        "cal",
        utc("2026-03-08T08:00:00Z"),
        utc("2026-03-08T10:00:00Z"),
        4096,
        10,
    );
    let starts: Vec<&str> = events.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(
        starts,
        vec![
            "2026-03-08T02:15:00 [America/Chicago]",
            "2026-03-08T02:45:00 [America/Chicago]",
        ]
    );
}

#[test]
fn bounds_shared_uid_thisandfuture_rdates_and_extra_masters_memory() {
    // 1. Shared-UID Form B THISANDFUTURE overrides with large descriptions and hundreds of
    // in-window RDATEs must stay bounded via compaction rather than cloning all occurrences.
    let big_desc = "a".repeat(16_000);
    let mut rdate_list = String::new();
    for day in 1..=28 {
        for hour in 0..16 {
            if !rdate_list.is_empty() {
                rdate_list.push(',');
            }
            let _ = write!(rdate_list, "202612{day:02}T{hour:02}0000Z");
        }
    }
    let mut ics_deltas = String::from(
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:rdate-amp\r\nSUMMARY:Master\r\n\
         DTSTART:20261101T090000Z\r\nDURATION:PT30M\r\nRRULE:FREQ=MONTHLY\r\nEND:VEVENT\r\n",
    );
    for i in 0..120 {
        let _ = write!(
            ics_deltas,
            "BEGIN:VEVENT\r\nUID:rdate-amp\r\nSUMMARY:Delta {i}\r\n\
             RECURRENCE-ID;RANGE=THISANDFUTURE:20261102T{h:02}{m:02}00Z\r\n\
             DTSTART:20261102T{h:02}{m:02}00Z\r\nDURATION:PT30M\r\n\
             DESCRIPTION:{big_desc}\r\nRDATE:{rdate_list}\r\nEND:VEVENT\r\n",
            h = i / 60,
            m = i % 60
        );
    }
    ics_deltas.push_str("END:VCALENDAR\r\n");

    let one = expand_vevents_in_window(
        &ics_deltas,
        "cal",
        utc("2026-12-01T00:00:00Z"),
        utc("2026-12-31T00:00:00Z"),
        16_000,
        1,
    );
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].start.as_deref(), Some("2026-12-01T00:00:00Z"));

    // 2. Shared-UID extra_masters with yearly daily-equivalent RRULEs compact incrementally.
    let mut ics_extra = String::from("BEGIN:VCALENDAR\r\n");
    for i in 0..200 {
        let _ = write!(
            ics_extra,
            "BEGIN:VEVENT\r\nUID:extra-amp\r\nSUMMARY:Extra {i}\r\n\
             DTSTART:20260101T080000Z\r\nDURATION:PT15M\r\n\
             RRULE:FREQ=YEARLY;BYMONTH=1,2,3,4,5,6,7,8,9,10,11,12;BYDAY=MO,TU,WE,TH,FR,SA,SU\r\n\
             DESCRIPTION:{big_desc}\r\nEND:VEVENT\r\n"
        );
    }
    ics_extra.push_str("END:VCALENDAR\r\n");

    let extra_out = expand_vevents_in_window(
        &ics_extra,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-15T00:00:00Z"),
        16_000,
        5,
    );
    assert_eq!(extra_out.len(), 5);
    assert!(
        extra_out
            .iter()
            .all(|e| e.start.as_deref() == Some("2026-12-08T08:00:00Z"))
    );
}

#[test]
fn deduplicates_form_b_rdates_and_respects_subsequent_form_a_cutoff() {
    // Duplicate RDATEs on a Form B delta are deduplicated, and RDATEs at/after a subsequent
    // Form A THISANDFUTURE cutoff are suppressed.
    let ics_dedup_cutoff = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:delta-dedup\r\n\
SUMMARY:Master\r\n\
DTSTART:20261201T090000Z\r\n\
DURATION:PT30M\r\n\
RRULE:FREQ=WEEKLY\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:delta-dedup\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE:20261202T090000Z\r\n\
SUMMARY:Delta B\r\n\
DTSTART:20261202T100000Z\r\n\
DURATION:PT30M\r\n\
RDATE:20261203T100000Z,20261203T100000Z,20261202T100000Z,20261215T100000Z\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:delta-dedup\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE:20261210T090000Z\r\n\
SUMMARY:Form A\r\n\
DTSTART:20261210T110000Z\r\n\
DURATION:PT30M\r\n\
RRULE:FREQ=WEEKLY;COUNT=1\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let deduped = expand_vevents_in_window(
        ics_dedup_cutoff,
        "cal",
        utc("2026-12-01T00:00:00Z"),
        utc("2026-12-20T00:00:00Z"),
        4096,
        20,
    );
    let pairs: Vec<(&str, Option<&str>)> = deduped
        .iter()
        .map(|e| (e.summary.as_str(), e.start.as_deref()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("Master", Some("2026-12-01T09:00:00Z")),
            ("Delta B", Some("2026-12-02T10:00:00Z")),
            ("Delta B", Some("2026-12-03T10:00:00Z")),
            ("Delta B", Some("2026-12-08T10:00:00Z")),
            ("Form A", Some("2026-12-10T11:00:00Z")),
        ]
    );
}

#[test]
fn bounds_active_delta_lookup_and_form_a_exclusions_and_preserves_mixed_tz_all_day_order() {
    // 1. Ancient COUNT=100000 RRULE + 1,024 Form B spring-forward-gap Zoned THISANDFUTURE deltas
    // must skip pre-window `accept` calls and use O(log D) active delta lookup.
    let mut ics_taf_cpu = String::from(
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:taf-cpu\r\nSUMMARY:Ancient\r\n\
         DTSTART:00010101T000000Z\r\nDURATION:PT30M\r\n\
         RRULE:FREQ=YEARLY;COUNT=100000;BYMONTH=1,2,3,4,5,6,7,8,9,10,11,12;\
         BYDAY=MO,TU,WE,TH,FR,SA,SU\r\nEND:VEVENT\r\n",
    );
    for i in 0..1_024 {
        let _ = write!(
            ics_taf_cpu,
            "BEGIN:VEVENT\r\nUID:taf-cpu\r\nSUMMARY:Gap Delta {i}\r\n\
             RECURRENCE-ID;RANGE=THISANDFUTURE;TZID=America/Chicago:20260308T023000\r\n\
             DTSTART;TZID=America/Chicago:20260308T023000\r\nDURATION:PT30M\r\nEND:VEVENT\r\n"
        );
    }
    ics_taf_cpu.push_str("END:VCALENDAR\r\n");

    let taf_res = expand_vevents_in_window(
        &ics_taf_cpu,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-15T00:00:00Z"),
        4096,
        10,
    );
    assert_eq!(taf_res.len(), 0);

    // 2. Many Form A THISANDFUTURE overrides + many Zoned single overrides under one UID must
    // build single-override exclusions once per UID group (linear, not O(F * S)).
    let mut ics_form_a = String::from("BEGIN:VCALENDAR\r\n");
    for i in 0..512 {
        let day = 1 + (i % 28);
        let month = 1 + (i / 28) % 12;
        let year = 2020 + (i / (28 * 12));
        let _ = write!(
            ics_form_a,
            "BEGIN:VEVENT\r\nUID:many-form-a\r\nSUMMARY:FormA {i}\r\n\
             RECURRENCE-ID;RANGE=THISANDFUTURE;TZID=America/Chicago:{year:04}{month:02}{day:02}T090000\r\n\
             DTSTART;TZID=America/Chicago:{year:04}{month:02}{day:02}T090000\r\n\
             RRULE:FREQ=YEARLY;COUNT=1\r\nEND:VEVENT\r\n"
        );
        let _ = write!(
            ics_form_a,
            "BEGIN:VEVENT\r\nUID:many-form-a\r\nSUMMARY:Single {i}\r\n\
             RECURRENCE-ID;TZID=America/Chicago:{year:04}{month:02}{day:02}T090000\r\n\
             DTSTART;TZID=America/Chicago:{year:04}{month:02}{day:02}T100000\r\nEND:VEVENT\r\n"
        );
    }
    ics_form_a.push_str("END:VCALENDAR\r\n");

    let form_a_res = expand_vevents_in_window(
        &ics_form_a,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-15T00:00:00Z"),
        4096,
        10,
    );
    assert_eq!(form_a_res.len(), 0);

    // 3. Mixed-timezone Form B THISANDFUTURE deltas on an all-day master preserve exact local-date
    // matching even when UTC instant order differs from local calendar date order.
    // Berlin 2026-12-09T00:00 = 2026-12-08T23:00Z (earlier UTC instant, local date Dec 9)
    // Chicago 2026-12-08T20:00 = 2026-12-09T02:00Z (later UTC instant, local date Dec 8)
    let ics_mixed_all_day = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:all-day-mixed-taf\r\n\
SUMMARY:Base\r\n\
DTSTART;VALUE=DATE:20261207\r\n\
RRULE:FREQ=DAILY;COUNT=4\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:all-day-mixed-taf\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE;TZID=Europe/Berlin:20261209T000000\r\n\
SUMMARY:Berlin Delta\r\n\
DTSTART;VALUE=DATE:20261209\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:all-day-mixed-taf\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE;TZID=America/Chicago:20261208T200000\r\n\
SUMMARY:Chicago Delta\r\n\
DTSTART;VALUE=DATE:20261208\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    let mixed = expand_vevents_in_window(
        ics_mixed_all_day,
        "cal",
        utc("2026-12-07T00:00:00Z"),
        utc("2026-12-11T00:00:00Z"),
        4096,
        10,
    );
    let summary_dates: Vec<(&str, Option<&str>)> = mixed
        .iter()
        .map(|e| (e.summary.as_str(), e.start.as_deref()))
        .collect();
    assert_eq!(
        summary_dates,
        vec![
            ("Base", Some("2026-12-07")),
            ("Chicago Delta", Some("2026-12-08")),
            ("Berlin Delta", Some("2026-12-09")),
            ("Berlin Delta", Some("2026-12-10")),
        ]
    );
}

#[test]
fn bounds_yearly_byday_bymonthday_bysetpos_cpu_and_handles_bitmask_intersections() {
    // 1. Adversarial SEC-R2-03 payload: 25 events with BYMONTH=1..12, 56 BYDAY entries,
    // 31 BYMONTHDAY entries, and BYSETPOS=366 across 2,026 years each (~50k periods total).
    let by_day = "MO,TU,WE,TH,FR,SA,SU,\
                  1MO,2MO,3MO,4MO,5MO,-1MO,-2MO,\
                  1TU,2TU,3TU,4TU,5TU,-1TU,-2TU,\
                  1WE,2WE,3WE,4WE,5WE,-1WE,-2WE,\
                  1TH,2TH,3TH,4TH,5TH,-1TH,-2TH,\
                  1FR,2FR,3FR,4FR,5FR,-1FR,-2FR,\
                  1SA,2SA,3SA,4SA,5SA,-1SA,-2SA,\
                  1SU,2SU,3SU,4SU,5SU,-1SU,-2SU";
    let by_month_day = "-15,-14,-13,-12,-11,-10,-9,-8,-7,-6,-5,-4,-3,-2,-1,\
                        16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31";
    let mut ics_dos = String::from("BEGIN:VCALENDAR\r\n");
    for i in 0..25 {
        let _ = write!(
            ics_dos,
            "BEGIN:VEVENT\r\nUID:quad-{i}\r\nDTSTART:00010101T000000Z\r\n\
             RRULE:FREQ=YEARLY;COUNT=2;BYMONTH=1,2,3,4,5,6,7,8,9,10,11,12;\
             BYDAY={by_day};BYMONTHDAY={by_month_day};BYSETPOS=366\r\nEND:VEVENT\r\n"
        );
    }
    ics_dos.push_str("END:VCALENDAR\r\n");

    let dos_events = expand_vevents_in_window(
        &ics_dos,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-15T00:00:00Z"),
        4096,
        10,
    );
    assert_eq!(dos_events.len(), 0);

    // 2. Bitmask BYDAY ∩ BYMONTHDAY correctness: Friday the 13ths in 2026 (Feb 13, Mar 13, Nov 13).
    let ics_fri13 = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:fri-13\r\n\
SUMMARY:Friday the 13th\r\n\
DTSTART;VALUE=DATE:20260213\r\n\
RRULE:FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    let fri13 = expand_vevents_in_window(
        ics_fri13,
        "cal",
        utc("2026-01-01T00:00:00Z"),
        utc("2027-01-01T00:00:00Z"),
        4096,
        10,
    );
    let fri13_dates: Vec<&str> = fri13.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(fri13_dates, vec!["2026-02-13", "2026-03-13", "2026-11-13"]);

    // 3. Bitmask YEARLY with negative BYMONTHDAY ∩ BYDAY + BYSETPOS=1,-1 and leap century check
    // (1900 is NOT a leap year; 2000 IS a leap year).
    let ics_combo = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:combo-setpos\r\n\
SUMMARY:First and Last Late-Month Weekday\r\n\
DTSTART;VALUE=DATE:20260129\r\n\
RRULE:FREQ=YEARLY;BYMONTH=1,2,12;BYDAY=MO,TU,WE,TH,FR;BYMONTHDAY=-1,-2,-3;BYSETPOS=1,-1\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:century-leap\r\n\
SUMMARY:Century Leap\r\n\
DTSTART;VALUE=DATE:18960229\r\n\
RRULE:FREQ=YEARLY\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
    // Jan 2026: -3,-2,-1 = 29(Thu),30(Fri),31(Sat) -> first weekday is 2026-01-29.
    // Dec 2026: -3,-2,-1 = 29(Tue),30(Wed),31(Thu) -> last weekday is 2026-12-31.
    let combo = expand_vevents_in_window(
        ics_combo,
        "cal",
        utc("2026-01-01T00:00:00Z"),
        utc("2027-01-01T00:00:00Z"),
        4096,
        10,
    );
    let combo_dates: Vec<&str> = combo.iter().filter_map(|e| e.start.as_deref()).collect();
    assert_eq!(combo_dates, vec!["2026-01-29", "2026-12-31"]);

    let century = expand_vevents_in_window(
        ics_combo,
        "cal",
        utc("1896-01-01T00:00:00Z"),
        utc("2005-01-01T00:00:00Z"),
        4096,
        50,
    );
    let leap_dates: Vec<&str> = century
        .iter()
        .filter(|e| e.uid == "century-leap")
        .filter_map(|e| e.start.as_deref())
        .collect();
    assert!(leap_dates.contains(&"1896-02-29"));
    assert!(!leap_dates.contains(&"1900-02-29"));
    assert!(leap_dates.contains(&"1904-02-29"));
    assert!(leap_dates.contains(&"2000-02-29"));
    assert!(leap_dates.contains(&"2004-02-29"));
}

#[test]
fn bounds_yearly_byday_candidate_budget_and_year_mask_correctness() {
    // 1. SEC-R3-01 scenario 1: 2,048 UIDs x 2 VEVENTs (4,096 total) with Zoned YEARLY;BYDAY=MO..SU
    // and 10-year TafDelta shift must stay bounded by the shared candidate work budget.
    let mut ics_taf = String::from("BEGIN:VCALENDAR\r\n");
    for i in 0..2_048 {
        let _ = write!(
            ics_taf,
            "BEGIN:VEVENT\r\nUID:amp-{i:04}\r\nSUMMARY:Amp {i}\r\n\
             DTSTART;TZID=America/Chicago:20161208T093000\r\nDURATION:P3660D\r\n\
             RRULE:FREQ=YEARLY;BYDAY=MO,TU,WE,TH,FR,SA,SU\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:amp-{i:04}\r\nSUMMARY:Amp Delta {i}\r\n\
             RECURRENCE-ID;RANGE=THISANDFUTURE;TZID=America/Chicago:20161208T093000\r\n\
             DTSTART;TZID=America/Chicago:20061208T093000\r\nDURATION:PT1M\r\nEND:VEVENT\r\n"
        );
    }
    ics_taf.push_str("END:VCALENDAR\r\n");

    let taf_events = expand_vevents_in_window(
        &ics_taf,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-15T00:00:00Z"),
        4096,
        1,
    );
    assert_eq!(taf_events.len(), 1);
    assert_eq!(taf_events[0].uid, "amp-0000");

    // 2. SEC-R3-01 scenario 2: 182 Zoned VEVENTs with ancient DTSTART and COUNT=100000 on
    // YEARLY;BYDAY=MO..SU must terminate within the shared candidate budget.
    let mut ics_count = String::from("BEGIN:VCALENDAR\r\n");
    for i in 0..182 {
        let _ = write!(
            ics_count,
            "BEGIN:VEVENT\r\nUID:cnt-{i:03}\r\n\
             DTSTART;TZID=America/Chicago:00010101T093000\r\nDURATION:PT30M\r\n\
             RRULE:FREQ=YEARLY;COUNT=100000;BYDAY=MO,TU,WE,TH,FR,SA,SU\r\nEND:VEVENT\r\n"
        );
    }
    ics_count.push_str("END:VCALENDAR\r\n");

    let count_events = expand_vevents_in_window(
        &ics_count,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-15T00:00:00Z"),
        4096,
        10,
    );
    assert_eq!(count_events.len(), 0);

    // 3. Year-mask correctness: YEARLY with yearly BYDAY ordinals (1MO, -1FR, 53TH),
    // BYSETPOS=1,-1,366 (leap day 366 in 2024 only), and fast-forwarded skip_before.
    let ics_year_mask = "BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:yearly-ords\r\n\
SUMMARY:Yearly Ordinals\r\n\
DTSTART;VALUE=DATE:20240101\r\n\
RRULE:FREQ=YEARLY;BYDAY=1MO,-1FR,53MO\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:yearly-day366\r\n\
SUMMARY:Leap Day 366\r\n\
DTSTART;VALUE=DATE:20241231\r\n\
RRULE:FREQ=YEARLY;BYDAY=MO,TU,WE,TH,FR,SA,SU;BYSETPOS=366\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:yearly-ff\r\n\
SUMMARY:Yearly Fast Forward\r\n\
DTSTART;VALUE=DATE:20200101\r\n\
RRULE:FREQ=YEARLY;BYDAY=TU,TH\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    // 2024 starts on Mon Jan 1 -> 1MO = 2024-01-01, 53MO = 2024-12-30, -1FR = 2024-12-27.
    let ords = expand_vevents_in_window(
        ics_year_mask,
        "cal",
        utc("2024-01-01T00:00:00Z"),
        utc("2025-01-01T00:00:00Z"),
        4096,
        200,
    );
    let ord_dates: Vec<&str> = ords
        .iter()
        .filter(|e| e.uid == "yearly-ords")
        .filter_map(|e| e.start.as_deref())
        .collect();
    assert_eq!(ord_dates, vec!["2024-01-01", "2024-12-27", "2024-12-30"]);
    let day366: Vec<&str> = ords
        .iter()
        .filter(|e| e.uid == "yearly-day366")
        .filter_map(|e| e.start.as_deref())
        .collect();
    assert_eq!(day366, vec!["2024-12-31"]);

    // In non-leap 2025, BYSETPOS=366 yields nothing; yearly-ff fast-forwards to Dec 2026 Tu/Th.
    let ff = expand_vevents_in_window(
        ics_year_mask,
        "cal",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-15T00:00:00Z"),
        4096,
        10,
    );
    let ff_dates: Vec<&str> = ff
        .iter()
        .filter(|e| e.uid == "yearly-ff")
        .filter_map(|e| e.start.as_deref())
        .collect();
    assert_eq!(ff_dates, vec!["2026-12-08", "2026-12-10"]);
    assert!(ff.iter().all(|e| e.uid != "yearly-day366"));
}
