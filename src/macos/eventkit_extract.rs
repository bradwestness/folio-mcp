//! Objective-C property extraction helpers for macOS `EventKit` (`EKCalendar`, `EKEvent`,
//! `EKReminder`, `EKParticipant`, `NSDate`, and `NSDateComponents`).

#![allow(unsafe_code)]

use chrono::{DateTime, Utc};
use objc2::rc::Retained;
use objc2_event_kit::{
    EKCalendar, EKCalendarType, EKEvent, EKEventStatus, EKParticipant, EKReminder,
};
use objc2_foundation::{NSDate, NSDateComponentUndefined, NSDateComponents};

use crate::macos::normalize::{
    RawMacCalendar, RawMacEvent, RawMacReminder, format_date_components,
};
use crate::macos::strip_mailto_prefix;

pub(crate) fn extract_raw_calendar(cal: &EKCalendar) -> RawMacCalendar {
    // SAFETY: All getters on `EKCalendar` / `EKSource` are read-only Objective-C accessors.
    unsafe {
        let identifier = cal.calendarIdentifier().to_string();
        let title = cal.title().to_string();
        let source_title = cal.source().map(|src| unsafe { src.title() }.to_string());
        let calendar_type = match cal.r#type() {
            EKCalendarType::Local => Some("local".to_string()),
            EKCalendarType::CalDAV => Some("caldav".to_string()),
            EKCalendarType::Exchange => Some("exchange".to_string()),
            EKCalendarType::Subscription => Some("subscription".to_string()),
            EKCalendarType::Birthday => Some("birthday".to_string()),
            _ => None,
        };
        RawMacCalendar {
            identifier,
            title,
            source_title,
            calendar_type,
        }
    }
}

pub(crate) fn extract_raw_event(ev: &EKEvent) -> RawMacEvent {
    // SAFETY: All getters on `EKEvent` / `EKCalendarItem` are read-only Objective-C accessors.
    unsafe {
        let uid = ev
            .calendarItemExternalIdentifier()
            .or_else(|| unsafe { ev.eventIdentifier() })
            .map_or_else(
                || unsafe { ev.calendarItemIdentifier() }.to_string(),
                |s| s.to_string(),
            );
        let calendar_id = ev.calendar().map_or_else(String::new, |c| {
            unsafe { c.calendarIdentifier() }.to_string()
        });
        let summary = ev.title().to_string();
        let start_epoch_secs = nsdate_to_epoch_secs(&ev.startDate());
        let end_epoch_secs = nsdate_to_epoch_secs(&ev.endDate());
        let all_day = ev.isAllDay();
        let location = ev.location().map(|s| s.to_string());
        let notes = ev.notes().map(|s| s.to_string());
        let organizer = ev.organizer().and_then(|p| format_participant(&p));
        let attendees = ev
            .attendees()
            .map(|arr| {
                arr.iter()
                    .filter_map(|p| format_participant(&p))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let status = match ev.status() {
            EKEventStatus::Confirmed => Some("CONFIRMED".to_string()),
            EKEventStatus::Tentative => Some("TENTATIVE".to_string()),
            EKEventStatus::Canceled => Some("CANCELLED".to_string()),
            _ => None,
        };
        let is_recurring = ev.hasRecurrenceRules();
        let occurrence_epoch_secs = ev.occurrenceDate().and_then(|d| nsdate_to_epoch_secs(&d));

        RawMacEvent {
            uid,
            calendar_id,
            summary,
            start_epoch_secs,
            end_epoch_secs,
            all_day,
            location,
            notes,
            organizer,
            attendees,
            status,
            is_recurring,
            occurrence_epoch_secs,
        }
    }
}

pub(crate) fn extract_raw_reminder(rem: &EKReminder) -> RawMacReminder {
    // SAFETY: All getters on `EKReminder` / `EKCalendarItem` are read-only Objective-C accessors.
    unsafe {
        let identifier = rem.calendarItemIdentifier().to_string();
        let list_id = rem.calendar().map_or_else(String::new, |c| {
            unsafe { c.calendarIdentifier() }.to_string()
        });
        let title = rem.title().to_string();
        let notes = rem.notes().map(|s| s.to_string());
        let completed = rem.isCompleted();
        let due = rem
            .dueDateComponents()
            .and_then(|comps| extract_date_components(&comps));
        let completion_epoch_secs = rem.completionDate().and_then(|d| nsdate_to_epoch_secs(&d));

        RawMacReminder {
            identifier,
            list_id,
            title,
            notes,
            completed,
            due,
            completion_epoch_secs,
        }
    }
}

pub(crate) fn date_to_nsdate(dt: DateTime<Utc>) -> Retained<NSDate> {
    #[allow(clippy::cast_precision_loss)]
    let secs = dt.timestamp() as f64;
    NSDate::dateWithTimeIntervalSince1970(secs)
}

fn format_participant(participant: &EKParticipant) -> Option<String> {
    // SAFETY: `name` and `URL` are read-only accessors on `EKParticipant`.
    let name = unsafe { participant.name() }.map(|s| s.to_string());
    let email = unsafe { participant.URL() }
        .absoluteString()
        .map(|s| s.to_string())
        .map(|raw| strip_mailto_prefix(&raw).to_string());
    match (
        name.filter(|s| !s.trim().is_empty()),
        email.filter(|s| !s.trim().is_empty()),
    ) {
        (Some(n), Some(e)) => Some(format!("{n} <{e}>")),
        (Some(n), None) => Some(n),
        (None, Some(e)) => Some(e),
        (None, None) => None,
    }
}

fn extract_date_components(comps: &NSDateComponents) -> Option<String> {
    let to_i32 = |v: isize| {
        (v != NSDateComponentUndefined)
            .then(|| i32::try_from(v).ok())
            .flatten()
    };
    let to_u32 = |v: isize| {
        (v != NSDateComponentUndefined)
            .then(|| u32::try_from(v).ok())
            .flatten()
    };
    format_date_components(
        to_i32(comps.year()),
        to_u32(comps.month()),
        to_u32(comps.day()),
        to_u32(comps.hour()),
        to_u32(comps.minute()),
        to_u32(comps.second()),
    )
}

fn nsdate_to_epoch_secs(date: &NSDate) -> Option<i64> {
    let secs = date.timeIntervalSince1970();
    // Clamp to valid RFC 5545 year bounds (0001..=9999) before float-to-int conversion.
    if !secs.is_finite() || !(-62_135_596_800.0..=253_402_300_799.0).contains(&secs) {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    Some(secs.round() as i64)
}
