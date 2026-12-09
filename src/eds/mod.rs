//! Linux Evolution Data Server (EDS) local cache adapter for instant offline
//! Calendar and Contacts queries alongside direct CalDAV/CardDAV.
//!
//! Pure parsing, S-expression query building, and recurrence/contact assembly live in
//! cross-platform modules (`ini`, `sexp`, and this module) so all logic is verified on
//! Linux, macOS, and Windows; only the `zbus` D-Bus transport (`dbus`) is Linux-only.

pub mod catalog;
#[cfg(target_os = "linux")]
pub mod dbus;
#[cfg(target_os = "linux")]
mod dbus_conn;
pub mod ini;
pub mod sexp;

use std::collections::HashSet;

use chrono::{DateTime, Utc};

use crate::caldav::ics::parse_raw_vevents_bounded;
use crate::caldav::{
    CalTimeWindow, MAX_EXPANSION_WORK_TOTAL, RawVevent, expand_raw_vevents,
    resolve_event_query_window,
};
use crate::carddav::query::{matches_contact_id, matches_contact_query};
use crate::carddav::vcard::parse_vcards;
use crate::eds::catalog::{EdsAddressBookSource, EdsCalendarSource, EdsCatalog};
use crate::eds::sexp::{
    MAX_RECURRING_UID_HYDRATION, build_time_range_sexp, has_eds_calendar_id_prefix,
    parse_eds_calendar_id,
};
#[cfg(target_os = "linux")]
use crate::eds::sexp::{
    build_contact_email_sexp, build_contact_search_sexp, format_eds_calendar_id,
};
use crate::error::{FolioError, Result};
#[cfg(target_os = "linux")]
use crate::model::CalendarSummary;
use crate::model::{
    AccountCapabilities, AccountSource, AccountSummary, CalendarEvent, ContactRecord,
};

/// Account identifier exposed for local / non-GOA Evolution Data Server sources.
pub const EDS_LOCAL_ACCOUNT_ID: &str = "eds_local";

/// Maximum cumulative D-Bus string payload bytes accepted in a single EDS operation (16 MiB).
pub const MAX_EDS_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Maximum raw `VEVENT` components collected across an EDS calendar query.
pub const MAX_COLLECTED_EDS_EVENTS: usize = 4_096;

/// Maximum contacts collected across EDS address books before sorting and truncating.
pub const MAX_COLLECTED_EDS_CONTACTS: usize = 2_000;

/// Builds the public [`AccountSummary`] for non-GOA local/standalone EDS sources,
/// returning `None` if EDS has neither local calendars nor local address books.
#[must_use]
pub fn local_account_summary(catalog: &EdsCatalog) -> Option<AccountSummary> {
    let has_calendar = !catalog.local_calendars().is_empty();
    let has_contacts = !catalog.local_addressbooks().is_empty();
    if !has_calendar && !has_contacts {
        return None;
    }
    Some(AccountSummary {
        id: EDS_LOCAL_ACCOUNT_ID.to_string(),
        name: "Evolution Data Server (Local)".to_string(),
        provider: "eds".to_string(),
        email: None,
        source: AccountSource::EvolutionDataServer,
        attention_needed: false,
        capabilities: AccountCapabilities {
            mail: false,
            calendar: has_calendar,
            contacts: has_contacts,
            tasks: false,
        },
    })
}

/// Selects the target [`EdsCalendarSource`] within an account's authorized calendar list.
///
/// Enforces account isolation: a requested `calendar_id` must belong to `calendars` for the
/// queried account, preventing cross-account EDS UID access.
pub fn select_calendar_source<'a>(
    calendars: &'a [&'a EdsCalendarSource],
    calendar_id: Option<&str>,
) -> Result<&'a EdsCalendarSource> {
    let Some(raw) = calendar_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return calendars.first().copied().ok_or_else(|| {
            FolioError::Backend("no Evolution Data Server calendars available for account".into())
        });
    };

    let target_uid = if has_eds_calendar_id_prefix(raw) {
        parse_eds_calendar_id(raw).ok_or_else(|| {
            FolioError::InvalidArgument(format!("invalid EDS calendar_id '{raw}'"))
        })?
    } else {
        raw
    };

    calendars
        .iter()
        .copied()
        .find(|cal| cal.uid == target_uid)
        .ok_or_else(|| {
            FolioError::InvalidArgument(format!(
                "EDS calendar '{raw}' not found for this account (call list_calendars to inspect valid IDs)"
            ))
        })
}

/// Extracts unique `UID`s of recurring `VEVENT`s (having `RRULE`, `RDATE`, or `RECURRENCE-ID`)
/// from an initial EDS `GetObjectList` batch so masters and detached `RECURRENCE-ID` overrides
/// can be hydrated.
#[must_use]
pub fn extract_recurring_uids(objects: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut uids = Vec::new();
    let mut parsed_total = 0usize;

    for obj in objects {
        let remaining = MAX_COLLECTED_EDS_EVENTS.saturating_sub(parsed_total);
        if remaining == 0 || uids.len() >= MAX_RECURRING_UID_HYDRATION {
            break;
        }
        let raw_list = parse_raw_vevents_bounded(obj, "", 0, remaining);
        parsed_total = parsed_total.saturating_add(raw_list.len());
        for raw in raw_list {
            if uids.len() >= MAX_RECURRING_UID_HYDRATION {
                break;
            }
            let needs_hydration = raw.recurrence_id.is_some()
                || raw.event.recurrence_rule.is_some()
                || !raw.rdates.is_empty();
            if needs_hydration && !raw.event.uid.is_empty() && seen.insert(raw.event.uid.clone()) {
                uids.push(raw.event.uid);
            }
        }
    }

    uids
}

/// Parses, merges (initial window results + hydrated recurring UID families), and expands
/// EDS `VEVENT` strings within `[win_start, win_end)` using the shared RFC 5545 expander.
#[must_use]
pub fn expand_eds_vevents(
    initial: &[String],
    hydrated: &[String],
    calendar_id: &str,
    win_start: DateTime<Utc>,
    win_end: DateTime<Utc>,
    limit: usize,
    max_body_chars: usize,
) -> Vec<CalendarEvent> {
    let effective_limit = limit.min(MAX_COLLECTED_EDS_EVENTS);
    if effective_limit == 0 {
        return Vec::new();
    }

    let mut combined: Vec<RawVevent> = Vec::new();
    let mut seen_keys: HashSet<(String, Option<String>, bool)> = HashSet::new();

    // Parse initial window objects first so standalone events and recurring masters in the
    // requested window can never be starved or dropped by historical overrides in `hydrated`.
    collect_vevents_bounded(
        initial,
        calendar_id,
        max_body_chars,
        MAX_COLLECTED_EDS_EVENTS,
        &mut seen_keys,
        &mut combined,
    );
    collect_vevents_bounded(
        hydrated,
        calendar_id,
        max_body_chars,
        MAX_COLLECTED_EDS_EVENTS,
        &mut seen_keys,
        &mut combined,
    );

    let win = CalTimeWindow {
        start: win_start,
        end: win_end,
    };
    let mut work_budget = MAX_EXPANSION_WORK_TOTAL;
    expand_raw_vevents(combined, win, effective_limit, &mut work_budget)
        .into_iter()
        .map(|e| e.event)
        .collect()
}

fn collect_vevents_bounded(
    objects: &[String],
    calendar_id: &str,
    max_body_chars: usize,
    cap: usize,
    seen_keys: &mut HashSet<(String, Option<String>, bool)>,
    out: &mut Vec<RawVevent>,
) {
    let mut parsed_total = 0usize;
    for obj in objects {
        let remaining = cap.saturating_sub(parsed_total);
        if remaining == 0 {
            break;
        }
        for raw in parse_raw_vevents_bounded(obj, calendar_id, max_body_chars, remaining) {
            parsed_total = parsed_total.saturating_add(1);
            if !raw.event.uid.is_empty() {
                let key = (
                    raw.event.uid.clone(),
                    raw.event.recurrence_id.clone(),
                    raw.recurrence_id_this_and_future,
                );
                if !seen_keys.insert(key) {
                    continue;
                }
            }
            out.push(raw);
        }
    }
}

/// Parses, filters, deduplicates, sorts, and bounds contacts returned from EDS address books.
#[must_use]
pub fn collect_eds_contacts_search(
    vcards_batches: &[Vec<String>],
    query: Option<&str>,
    limit: usize,
    max_note_chars: usize,
) -> Vec<ContactRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let trimmed_query = query.map(str::trim).filter(|s| !s.is_empty());
    let mut contacts = Vec::new();
    let mut seen_ids = HashSet::new();

    'outer: for batch in vcards_batches {
        for raw_vcard in batch {
            for contact in parse_vcards(raw_vcard, "", max_note_chars) {
                if !matches_contact_query(&contact, trimmed_query) {
                    continue;
                }
                if !contact.id.is_empty() && !seen_ids.insert(contact.id.to_ascii_lowercase()) {
                    continue;
                }
                contacts.push(contact);
                if contacts.len() >= MAX_COLLECTED_EDS_CONTACTS {
                    break 'outer;
                }
            }
        }
    }

    contacts.sort_by_key(|c| c.full_name.to_lowercase());
    contacts.truncate(limit);
    contacts
}

/// Finds a single contact matching `contact_id` (by UID or exact email) inside a vCard slice.
#[must_use]
pub fn find_eds_contact_exact(
    vcards: &[String],
    contact_id: &str,
    max_note_chars: usize,
) -> Option<ContactRecord> {
    let target = contact_id.trim();
    if target.is_empty() {
        return None;
    }
    for raw_vcard in vcards {
        for contact in parse_vcards(raw_vcard, "", max_note_chars) {
            if matches_contact_id(&contact, target) {
                return Some(contact);
            }
        }
    }
    None
}

/// Lists calendars from a resolved [`EdsCatalog`] scoped to either a GOA account ID or local EDS.
#[must_use]
pub fn scoped_calendars<'a>(
    catalog: &'a EdsCatalog,
    goa_account_id: Option<&str>,
) -> Vec<&'a EdsCalendarSource> {
    match goa_account_id {
        Some(id) => catalog.calendars_for_goa(id),
        None => catalog.local_calendars(),
    }
}

/// Lists address books from a resolved [`EdsCatalog`] scoped to either a GOA account ID or local EDS.
#[must_use]
pub fn scoped_addressbooks<'a>(
    catalog: &'a EdsCatalog,
    goa_account_id: Option<&str>,
) -> Vec<&'a EdsAddressBookSource> {
    match goa_account_id {
        Some(id) => catalog.addressbooks_for_goa(id),
        None => catalog.local_addressbooks(),
    }
}

/// Builds the EDS query window and S-expression using the shared RFC 4791/5545 window validator.
pub fn resolve_eds_event_window(
    start: Option<&str>,
    end: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>, String)> {
    let (start_dt, end_dt) = resolve_event_query_window(start, end, now)?;
    let sexp = build_time_range_sexp(start_dt, end_dt);
    Ok((start_dt, end_dt, sexp))
}

/// Discovers the local EDS catalog over D-Bus on Linux.
#[cfg(target_os = "linux")]
pub async fn discover_catalog() -> Result<EdsCatalog> {
    dbus::discover_catalog().await
}

/// Lists EDS calendars for a GOA account (`Some(goa_id)`) or local EDS (`None`).
///
/// Returns `Ok(None)` when `goa_account_id` is `Some(_)` and EDS has no linked calendars
/// (signaling the caller to fall back to direct CalDAV).
#[cfg(target_os = "linux")]
pub async fn list_calendars_for_scope(
    goa_account_id: Option<&str>,
) -> Result<Option<Vec<CalendarSummary>>> {
    let catalog = discover_catalog().await?;
    let cals = scoped_calendars(&catalog, goa_account_id);
    if cals.is_empty() {
        return if goa_account_id.is_some() {
            Ok(None)
        } else {
            Ok(Some(Vec::new()))
        };
    }
    Ok(Some(
        cals.into_iter()
            .map(EdsCalendarSource::to_summary)
            .collect(),
    ))
}

/// Lists events from EDS's local cache for a GOA account (`Some(goa_id)`) or local EDS (`None`).
///
/// Returns `Ok(None)` when `goa_account_id` is `Some(_)` and EDS has no linked calendars
/// (unless the caller explicitly requested an `eds:` calendar ID).
#[cfg(target_os = "linux")]
pub async fn list_events_for_scope(
    goa_account_id: Option<&str>,
    calendar_id: Option<&str>,
    start: Option<&str>,
    end: Option<&str>,
    limit: usize,
    max_body_chars: usize,
) -> Result<Option<Vec<CalendarEvent>>> {
    let (start_dt, end_dt, time_range_sexp) = resolve_eds_event_window(start, end, Utc::now())?;
    let catalog = discover_catalog().await?;
    let cals = scoped_calendars(&catalog, goa_account_id);
    if cals.is_empty() {
        let explicit_eds = calendar_id.is_some_and(has_eds_calendar_id_prefix);
        if goa_account_id.is_some() && !explicit_eds {
            return Ok(None);
        }
        return Err(FolioError::Backend(
            "no Evolution Data Server calendars available for this account".into(),
        ));
    }

    let selected = select_calendar_source(&cals, calendar_id)?;
    if limit == 0 {
        return Ok(Some(Vec::new()));
    }

    let (initial, hydrated) = dbus::query_calendar_objects(&selected.uid, &time_range_sexp).await?;
    let cal_id = format_eds_calendar_id(&selected.uid);
    let events = expand_eds_vevents(
        &initial,
        &hydrated,
        &cal_id,
        start_dt,
        end_dt,
        limit,
        max_body_chars,
    );
    Ok(Some(events))
}

/// Searches contacts in EDS's local cache for a GOA account (`Some(goa_id)`) or local EDS (`None`).
///
/// Returns `Ok(None)` when `goa_account_id` is `Some(_)` and EDS has no linked address books.
#[cfg(target_os = "linux")]
pub async fn search_contacts_for_scope(
    goa_account_id: Option<&str>,
    query: Option<&str>,
    limit: usize,
    max_note_chars: usize,
) -> Result<Option<Vec<ContactRecord>>> {
    if limit == 0 {
        return Ok(Some(Vec::new()));
    }
    let catalog = discover_catalog().await?;
    let books = scoped_addressbooks(&catalog, goa_account_id);
    if books.is_empty() {
        return if goa_account_id.is_some() {
            Ok(None)
        } else {
            Ok(Some(Vec::new()))
        };
    }

    let sexp = build_contact_search_sexp(query);
    let book_uids: Vec<&str> = books.iter().map(|b| b.uid.as_str()).collect();
    let batches = dbus::query_addressbooks_vcards(&book_uids, &sexp).await?;

    Ok(Some(collect_eds_contacts_search(
        &batches,
        query,
        limit,
        max_note_chars,
    )))
}

/// Fetches a single contact by UID or exact email from EDS's local cache.
///
/// Returns `Ok(None)` when `goa_account_id` is `Some(_)` and EDS has no linked address books.
#[cfg(target_os = "linux")]
pub async fn get_contact_for_scope(
    goa_account_id: Option<&str>,
    contact_id: &str,
    max_note_chars: usize,
) -> Result<Option<ContactRecord>> {
    let target = contact_id.trim();
    if target.is_empty() {
        return Err(FolioError::InvalidArgument(
            "contact_id must not be empty".into(),
        ));
    }

    let catalog = discover_catalog().await?;
    let books = scoped_addressbooks(&catalog, goa_account_id);
    if books.is_empty() {
        return if goa_account_id.is_some() {
            Ok(None)
        } else {
            Err(FolioError::InvalidArgument(format!(
                "contact '{contact_id}' not found"
            )))
        };
    }

    let email_sexp = build_contact_email_sexp(target);
    let any_sexp = build_contact_search_sexp(Some(target));
    let book_uids: Vec<&str> = books.iter().map(|b| b.uid.as_str()).collect();
    if let Some(found) = dbus::lookup_contact_across_books(
        &book_uids,
        target,
        &email_sexp,
        &any_sexp,
        max_note_chars,
    )
    .await?
    {
        return Ok(Some(found));
    }

    Err(FolioError::InvalidArgument(format!(
        "contact '{contact_id}' not found"
    )))
}
