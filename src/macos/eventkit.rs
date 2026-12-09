//! macOS `EventKit` FFI adapter (`objc2-event-kit`) for strictly read-only
//! Calendar (`EKEntityType::Event`) and Reminders (`EKEntityType::Reminder`) queries.
//!
//! All Objective-C calls are isolated here behind `#[allow(unsafe_code)]`, wrapped in
//! `autoreleasepool`, and executed on `tokio::task::spawn_blocking` with a 15-second timeout.

#![allow(unsafe_code)]

use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use block2::RcBlock;
use chrono::Utc;
use objc2::rc::{Retained, autoreleasepool};
use objc2_event_kit::{EKAuthorizationStatus, EKCalendar, EKEntityType, EKEventStore, EKReminder};
use objc2_foundation::NSArray;

use crate::caldav::resolve_event_query_window;
use crate::error::{FolioError, Result};
use crate::macos::MacosAuthStatus;
use crate::macos::eventkit_extract::{
    date_to_nsdate, extract_raw_calendar, extract_raw_event, extract_raw_reminder,
};
use crate::macos::normalize::{
    MAX_MACOS_EVENTS, MAX_MACOS_TASKS, RawMacReminder, RawMacReminderList, chunk_eventkit_window,
    normalize_calendars, normalize_events, normalize_reminder_lists, normalize_reminders,
    resolve_ek_target_id,
};
use crate::model::{CalendarEvent, CalendarSummary, TaskItem, TaskListSummary};

const EVENTKIT_TIMEOUT: Duration = Duration::from_secs(15);
/// Inner timeout for asynchronous `fetchRemindersMatchingPredicate:completion:` waits, kept
/// strictly shorter than [`EVENTKIT_TIMEOUT`] so `cancelFetchRequest:` always runs before
/// `run_blocking`'s outer timeout can detach the worker.
const EVENTKIT_FETCH_TIMEOUT: Duration = Duration::from_secs(14);

/// Returns the current non-blocking macOS TCC authorization status for Calendar events.
#[must_use]
pub fn calendar_auth_status() -> MacosAuthStatus {
    // SAFETY: `authorizationStatusForEntityType:` is a thread-safe class method with no
    // preconditions and never triggers UI prompts.
    let raw = unsafe { EKEventStore::authorizationStatusForEntityType(EKEntityType::Event) };
    map_ek_auth_status(raw)
}

/// Returns the current non-blocking macOS TCC authorization status for Reminders.
#[must_use]
pub fn reminders_auth_status() -> MacosAuthStatus {
    // SAFETY: `authorizationStatusForEntityType:` is a thread-safe class method with no
    // preconditions and never triggers UI prompts.
    let raw = unsafe { EKEventStore::authorizationStatusForEntityType(EKEntityType::Reminder) };
    map_ek_auth_status(raw)
}

/// Lists all macOS `EventKit` event calendars (read-only).
pub async fn list_calendars() -> Result<Vec<CalendarSummary>> {
    ensure_readable(calendar_auth_status(), "Calendar")?;
    run_blocking("list_calendars", || {
        autoreleasepool(|_| {
            // SAFETY: `EKEventStore::new` creates an isolated read-only store handle.
            let store = unsafe { EKEventStore::new() };
            let cals = unsafe { store.calendarsForEntityType(EKEntityType::Event) };
            let mut raw = Vec::new();
            for cal in cals {
                raw.push(extract_raw_calendar(&cal));
            }
            Ok(normalize_calendars(raw))
        })
    })
    .await
}

/// Lists `EventKit` calendar events within `[start, end]` (automatically expanded by `EventKit`).
pub async fn list_events(
    calendar_id: Option<&str>,
    start: Option<&str>,
    end: Option<&str>,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<CalendarEvent>> {
    let (win_start, win_end) = resolve_event_query_window(start, end, Utc::now())?;
    ensure_readable(calendar_auth_status(), "Calendar")?;
    if limit == 0 {
        return Ok(Vec::new());
    }

    let requested_id = calendar_id.map(ToString::to_string);
    run_blocking("list_events", move || {
        autoreleasepool(|_| {
            // SAFETY: `EKEventStore::new` creates an isolated store handle for read queries.
            let store = unsafe { EKEventStore::new() };
            let all_cals = unsafe { store.calendarsForEntityType(EKEntityType::Event) };
            let selected_cals = filter_calendars(&all_cals, requested_id.as_deref())?;
            if selected_cals.is_empty() {
                return Ok(Vec::new());
            }

            let cal_refs: Vec<&EKCalendar> = selected_cals.iter().map(Retained::as_ref).collect();
            let cal_array = NSArray::from_slice(&cal_refs);

            let mut raw_events = Vec::new();
            for (chunk_start, chunk_end) in chunk_eventkit_window(win_start, win_end) {
                if raw_events.len() >= MAX_MACOS_EVENTS {
                    break;
                }
                let start_ns = date_to_nsdate(chunk_start);
                let end_ns = date_to_nsdate(chunk_end);
                // SAFETY: `start_ns`, `end_ns`, and `cal_array` are valid Foundation objects.
                let predicate = unsafe {
                    store.predicateForEventsWithStartDate_endDate_calendars(
                        &start_ns,
                        &end_ns,
                        Some(&cal_array),
                    )
                };
                let events = unsafe { store.eventsMatchingPredicate(&predicate) };
                for ev in events {
                    if raw_events.len() >= MAX_MACOS_EVENTS {
                        break;
                    }
                    raw_events.push(extract_raw_event(&ev));
                }
            }

            Ok(normalize_events(
                raw_events,
                win_start,
                win_end,
                limit,
                max_body_chars,
            ))
        })
    })
    .await
}

/// Lists all macOS `EventKit` reminder lists (read-only).
pub async fn list_task_lists() -> Result<Vec<TaskListSummary>> {
    ensure_readable(reminders_auth_status(), "Reminders")?;
    run_blocking("list_task_lists", || {
        autoreleasepool(|_| {
            // SAFETY: `EKEventStore::new` creates an isolated store handle for read queries.
            let store = unsafe { EKEventStore::new() };
            let lists = unsafe { store.calendarsForEntityType(EKEntityType::Reminder) };
            let mut raw = Vec::new();
            for list in lists {
                // SAFETY: `calendarIdentifier` and `title` return retained `NSString`s.
                let identifier = unsafe { list.calendarIdentifier() }.to_string();
                let title = unsafe { list.title() }.to_string();
                raw.push(RawMacReminderList { identifier, title });
            }
            Ok(normalize_reminder_lists(raw))
        })
    })
    .await
}

/// Lists reminders from macOS `EventKit` (optionally scoped to `list_id`).
pub async fn list_tasks(
    list_id: Option<&str>,
    include_completed: bool,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<TaskItem>> {
    ensure_readable(reminders_auth_status(), "Reminders")?;
    if limit == 0 {
        return Ok(Vec::new());
    }

    let requested_id = list_id.map(ToString::to_string);
    run_blocking("list_tasks", move || {
        autoreleasepool(|_| {
            // SAFETY: `EKEventStore::new` creates an isolated store handle for read queries.
            let store = unsafe { EKEventStore::new() };
            let all_lists = unsafe { store.calendarsForEntityType(EKEntityType::Reminder) };
            let selected_lists = filter_calendars(&all_lists, requested_id.as_deref())?;
            if selected_lists.is_empty() {
                return Ok(Vec::new());
            }

            let list_refs: Vec<&EKCalendar> = selected_lists.iter().map(Retained::as_ref).collect();
            let list_array = NSArray::from_slice(&list_refs);
            let raw_reminders = fetch_reminders_sync(&store, &list_array, include_completed)?;

            Ok(normalize_reminders(
                raw_reminders,
                include_completed,
                limit,
                max_body_chars,
            ))
        })
    })
    .await
}

fn fetch_reminders_sync(
    store: &EKEventStore,
    list_array: &NSArray<EKCalendar>,
    include_completed: bool,
) -> Result<Vec<RawMacReminder>> {
    let predicate = if include_completed {
        // SAFETY: `list_array` is a valid `NSArray<EKCalendar>` for Reminders.
        unsafe { store.predicateForRemindersInCalendars(Some(list_array)) }
    } else {
        // SAFETY: `None` date bounds fetch all incomplete reminders in `list_array`, avoiding
        // loading or truncating on historical completed reminders.
        unsafe {
            store.predicateForIncompleteRemindersWithDueDateStarting_ending_calendars(
                None,
                None,
                Some(list_array),
            )
        }
    };

    let (tx, rx) = mpsc::sync_channel::<Vec<RawMacReminder>>(1);
    let tx_slot = Arc::new(Mutex::new(Some(tx)));
    let tx_slot_cb = Arc::clone(&tx_slot);
    let completion = RcBlock::new(move |reminders_ptr: *mut NSArray<EKReminder>| {
        // Hold `tx_slot_cb` across extraction so the timeout path cannot drop `store` while
        // this callback is still reading `EKReminder` properties from `reminders_ptr`.
        let Ok(mut guard) = tx_slot_cb.lock() else {
            return;
        };
        let Some(sender) = guard.take() else {
            return;
        };
        let mut extracted = Vec::new();
        if !reminders_ptr.is_null() {
            autoreleasepool(|_| {
                // SAFETY: EventKit guarantees `reminders_ptr`, when non-null, points to a valid
                // `NSArray<EKReminder>` for the duration of the completion block.
                let arr: &NSArray<EKReminder> = unsafe { &*reminders_ptr };
                for rem in arr {
                    if !include_completed && unsafe { rem.isCompleted() } {
                        continue;
                    }
                    if extracted.len() >= MAX_MACOS_TASKS {
                        break;
                    }
                    extracted.push(extract_raw_reminder(&rem));
                }
            });
        }
        drop(guard);
        let _ = sender.try_send(extracted);
    });

    // SAFETY: `store` stays alive on this thread until `rx.recv_timeout` completes or cancels
    // `fetch_id`; `completion` is an `RcBlock` safe to copy onto EventKit's background queue.
    let fetch_id =
        unsafe { store.fetchRemindersMatchingPredicate_completion(&predicate, &completion) };

    match rx.recv_timeout(EVENTKIT_FETCH_TIMEOUT) {
        Ok(raw) => Ok(raw),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // Disarm the callback before cancelling and dropping `store`; if it was already
            // mid-extraction, acquiring `tx_slot` waits for it to finish before `store` drops.
            if let Ok(mut guard) = tx_slot.lock() {
                let _ = guard.take();
            }
            if let Ok(raw) = rx.try_recv() {
                return Ok(raw);
            }
            // SAFETY: `fetch_id` was returned by `fetchRemindersMatchingPredicate:completion:`
            // on this same `store` instance.
            unsafe { store.cancelFetchRequest(&fetch_id) };
            Err(FolioError::Backend(format!(
                "macOS EventKit reminder fetch timed out after {}s",
                EVENTKIT_FETCH_TIMEOUT.as_secs()
            )))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(FolioError::Backend(
            "macOS EventKit reminder fetch terminated without delivering results".into(),
        )),
    }
}

fn filter_calendars(
    all_cals: &NSArray<EKCalendar>,
    requested_id: Option<&str>,
) -> Result<Vec<Retained<EKCalendar>>> {
    let mut ids = Vec::new();
    let mut items = Vec::new();
    for cal in all_cals {
        // SAFETY: `calendarIdentifier` returns a valid retained `NSString`.
        let id = unsafe { cal.calendarIdentifier() }.to_string();
        ids.push(id);
        items.push(cal);
    }

    let Some(target) = resolve_ek_target_id(&ids, requested_id)? else {
        return Ok(items);
    };

    let matched = ids
        .iter()
        .zip(items)
        .find_map(|(id, cal)| (id == target).then_some(cal))
        .into_iter()
        .collect();
    Ok(matched)
}

const fn map_ek_auth_status(raw: EKAuthorizationStatus) -> MacosAuthStatus {
    match raw {
        EKAuthorizationStatus::FullAccess => MacosAuthStatus::Authorized,
        EKAuthorizationStatus::NotDetermined => MacosAuthStatus::NotDetermined,
        EKAuthorizationStatus::Restricted => MacosAuthStatus::Restricted,
        EKAuthorizationStatus::WriteOnly => MacosAuthStatus::WriteOnly,
        // Covers `Denied` and any unknown future authorization status.
        _ => MacosAuthStatus::Denied,
    }
}

fn ensure_readable(status: MacosAuthStatus, domain: &str) -> Result<()> {
    if status.is_readable() {
        Ok(())
    } else {
        Err(FolioError::Backend(format!(
            "macOS {domain} access unavailable ({}): grant access in System Settings > Privacy & Security",
            status.doctor_label()
        )))
    }
}

async fn run_blocking<T, F>(stage: &str, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let handle = tokio::task::spawn_blocking(f);
    tokio::time::timeout(EVENTKIT_TIMEOUT, handle)
        .await
        .map_err(|_| {
            FolioError::Backend(format!(
                "macOS EventKit {stage} timed out after {}s",
                EVENTKIT_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|err| FolioError::Backend(format!("macOS EventKit {stage} failed: {err}")))?
}
