//! Pure-Rust `zbus` D-Bus client for Linux Evolution Data Server (EDS):
//! `Sources5` (`SourceManager`), `Calendar8` (`CalendarFactory` / `Calendar`),
//! and `AddressBook10` (`AddressBookFactory` / `AddressBook`).
//!
//! Strictly read-only against EDS's local cache: never invokes `Refresh()` or any
//! write/modify/remove methods, and never touches OAuth tokens or passwords.

use std::collections::HashMap;

use tokio::time::Instant;
use zbus::Connection;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

use crate::eds::catalog::{EdsCatalog, parse_eds_catalog};
use crate::eds::dbus_conn::{
    EDS_OPERATION_DEADLINE, call_eds, close_backend, connect_session, enforce_message_budget,
    enforce_payload_budget, resolve_eds_bus_name,
};
use crate::eds::sexp::{build_uid_batch_sexp, validate_eds_backend_target};
use crate::eds::{extract_recurring_uids, find_eds_contact_exact};
use crate::error::{FolioError, Result};
use crate::model::ContactRecord;
use crate::sanitize::sanitize_single_line;

const SOURCES_BUS_PREFIX: &str = "org.gnome.evolution.dataserver.Sources";
const DEFAULT_SOURCES_BUS: &str = "org.gnome.evolution.dataserver.Sources5";
const SOURCE_MANAGER_PATH: &str = "/org/gnome/evolution/dataserver/SourceManager";
const OBJECT_MANAGER_IFACE: &str = "org.freedesktop.DBus.ObjectManager";
const SOURCE_IFACE: &str = "org.gnome.evolution.dataserver.Source";

const CALENDAR_BUS_PREFIX: &str = "org.gnome.evolution.dataserver.Calendar";
const DEFAULT_CALENDAR_BUS: &str = "org.gnome.evolution.dataserver.Calendar8";
const CALENDAR_FACTORY_PATH: &str = "/org/gnome/evolution/dataserver/CalendarFactory";
const CALENDAR_FACTORY_IFACE: &str = "org.gnome.evolution.dataserver.CalendarFactory";
const CALENDAR_IFACE: &str = "org.gnome.evolution.dataserver.Calendar";

const ADDRESSBOOK_BUS_PREFIX: &str = "org.gnome.evolution.dataserver.AddressBook";
const DEFAULT_ADDRESSBOOK_BUS: &str = "org.gnome.evolution.dataserver.AddressBook10";
const ADDRESSBOOK_FACTORY_PATH: &str = "/org/gnome/evolution/dataserver/AddressBookFactory";
const ADDRESSBOOK_FACTORY_IFACE: &str = "org.gnome.evolution.dataserver.AddressBookFactory";
const ADDRESSBOOK_IFACE: &str = "org.gnome.evolution.dataserver.AddressBook";

type ManagedObjects = HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>>;

/// Discovers all enabled Calendar and Address Book sources registered in EDS `SourceManager`.
pub async fn discover_catalog() -> Result<EdsCatalog> {
    let deadline = Instant::now() + EDS_OPERATION_DEADLINE;
    let conn = connect_session(deadline).await?;
    let sources_bus =
        resolve_eds_bus_name(&conn, deadline, SOURCES_BUS_PREFIX, DEFAULT_SOURCES_BUS).await;

    let reply = call_eds(
        &conn,
        deadline,
        "Sources GetManagedObjects",
        &sources_bus,
        SOURCE_MANAGER_PATH,
        OBJECT_MANAGER_IFACE,
        "GetManagedObjects",
        &(),
    )
    .await?;

    let _ = enforce_message_budget(&reply, 0)?;
    let objects: ManagedObjects = reply.body().deserialize().map_err(|err| {
        FolioError::Parse(format!(
            "failed to decode EDS SourceManager GetManagedObjects reply: {}",
            sanitize_single_line(&err.to_string(), 200)
        ))
    })?;

    let pairs = extract_source_pairs(&objects);
    Ok(parse_eds_catalog(&pairs))
}

/// Queries a single EDS calendar's local cache by S-expression, automatically hydrating
/// detached `RECURRENCE-ID` overrides for any recurring master UIDs encountered.
pub async fn query_calendar_objects(
    source_uid: &str,
    time_range_sexp: &str,
) -> Result<(Vec<String>, Vec<String>)> {
    let deadline = Instant::now() + EDS_OPERATION_DEADLINE;
    let conn = connect_session(deadline).await?;
    let factory_bus =
        resolve_eds_bus_name(&conn, deadline, CALENDAR_BUS_PREFIX, DEFAULT_CALENDAR_BUS).await;

    let open_reply = call_eds(
        &conn,
        deadline,
        "OpenCalendar",
        &factory_bus,
        CALENDAR_FACTORY_PATH,
        CALENDAR_FACTORY_IFACE,
        "OpenCalendar",
        &(source_uid,),
    )
    .await?;

    let _ = enforce_message_budget(&open_reply, 0)?;
    let (object_path, bus_name): (String, String) =
        open_reply.body().deserialize().map_err(|err| {
            FolioError::Parse(format!(
                "invalid EDS OpenCalendar reply: {}",
                sanitize_single_line(&err.to_string(), 200)
            ))
        })?;
    validate_eds_backend_target(&object_path, &bus_name)?;

    let query_result =
        run_open_calendar_queries(&conn, deadline, &bus_name, &object_path, time_range_sexp).await;
    close_backend(&conn, &bus_name, &object_path, CALENDAR_IFACE).await;
    query_result
}

async fn run_open_calendar_queries(
    conn: &Connection,
    deadline: Instant,
    bus_name: &str,
    object_path: &str,
    time_range_sexp: &str,
) -> Result<(Vec<String>, Vec<String>)> {
    let _ = call_eds(
        conn,
        deadline,
        "Calendar Open",
        bus_name,
        object_path,
        CALENDAR_IFACE,
        "Open",
        &(),
    )
    .await?;

    let reply = call_eds(
        conn,
        deadline,
        "Calendar GetObjectList",
        bus_name,
        object_path,
        CALENDAR_IFACE,
        "GetObjectList",
        &(time_range_sexp,),
    )
    .await?;
    let _ = enforce_message_budget(&reply, 0)?;
    let initial: Vec<String> = reply.body().deserialize().map_err(|err| {
        FolioError::Parse(format!(
            "invalid EDS Calendar GetObjectList reply: {}",
            sanitize_single_line(&err.to_string(), 200)
        ))
    })?;
    let used_bytes = enforce_payload_budget(&initial, 0)?;

    let recurring_uids = extract_recurring_uids(&initial);
    let hydrated = if let Some(uid_sexp) = build_uid_batch_sexp(&recurring_uids) {
        match call_eds(
            conn,
            deadline,
            "Calendar GetObjectList (recurrence overrides)",
            bus_name,
            object_path,
            CALENDAR_IFACE,
            "GetObjectList",
            &(uid_sexp.as_str(),),
        )
        .await
        {
            Ok(extra_reply) => {
                let _ = enforce_message_budget(&extra_reply, used_bytes)?;
                let extra: Vec<String> = extra_reply.body().deserialize().map_err(|err| {
                    FolioError::Parse(format!(
                        "invalid EDS Calendar override reply: {}",
                        sanitize_single_line(&err.to_string(), 200)
                    ))
                })?;
                let _ = enforce_payload_budget(&extra, used_bytes)?;
                extra
            }
            Err(err) => {
                tracing::debug!(
                    "EDS recurrence override hydration skipped (using initial window results): {err}"
                );
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    Ok((initial, hydrated))
}

/// Queries multiple EDS address books' local caches with `GetContactList(sexp)`,
/// sharing one D-Bus session connection, overall deadline, and cumulative byte budget.
pub async fn query_addressbooks_vcards(
    source_uids: &[&str],
    sexp: &str,
) -> Result<Vec<Vec<String>>> {
    if source_uids.is_empty() {
        return Ok(Vec::new());
    }
    let deadline = Instant::now() + EDS_OPERATION_DEADLINE;
    let conn = connect_session(deadline).await?;
    let factory_bus = resolve_eds_bus_name(
        &conn,
        deadline,
        ADDRESSBOOK_BUS_PREFIX,
        DEFAULT_ADDRESSBOOK_BUS,
    )
    .await;

    let mut batches = Vec::with_capacity(source_uids.len());
    let mut used_bytes = 0usize;
    for &source_uid in source_uids {
        let (object_path, bus_name) =
            open_addressbook(&conn, deadline, &factory_bus, source_uid).await?;
        let book_result = async {
            let reply = call_eds(
                &conn,
                deadline,
                "AddressBook GetContactList",
                &bus_name,
                &object_path,
                ADDRESSBOOK_IFACE,
                "GetContactList",
                &(sexp,),
            )
            .await?;
            let _ = enforce_message_budget(&reply, used_bytes)?;
            let vcards: Vec<String> = reply.body().deserialize().map_err(|err| {
                FolioError::Parse(format!(
                    "invalid EDS AddressBook GetContactList reply: {}",
                    sanitize_single_line(&err.to_string(), 200)
                ))
            })?;
            let next_used = enforce_payload_budget(&vcards, used_bytes)?;
            Ok((vcards, next_used))
        }
        .await;
        close_backend(&conn, &bus_name, &object_path, ADDRESSBOOK_IFACE).await;
        let (vcards, next_used) = book_result?;
        used_bytes = next_used;
        batches.push(vcards);
    }
    Ok(batches)
}

/// Looks up a single contact across EDS address books by UID (`GetContact`) with fallback
/// to `GetContactList`, sharing one D-Bus connection, deadline, and cumulative byte budget.
pub async fn lookup_contact_across_books(
    source_uids: &[&str],
    contact_id: &str,
    email_sexp: &str,
    any_field_sexp: &str,
    max_note_chars: usize,
) -> Result<Option<ContactRecord>> {
    if source_uids.is_empty() {
        return Ok(None);
    }
    let deadline = Instant::now() + EDS_OPERATION_DEADLINE;
    let conn = connect_session(deadline).await?;
    let factory_bus = resolve_eds_bus_name(
        &conn,
        deadline,
        ADDRESSBOOK_BUS_PREFIX,
        DEFAULT_ADDRESSBOOK_BUS,
    )
    .await;

    let mut used_bytes = 0usize;
    for &source_uid in source_uids {
        let (object_path, bus_name) =
            open_addressbook(&conn, deadline, &factory_bus, source_uid).await?;
        let book_result = lookup_in_open_addressbook(
            &conn,
            deadline,
            &bus_name,
            &object_path,
            contact_id,
            email_sexp,
            any_field_sexp,
            max_note_chars,
            &mut used_bytes,
        )
        .await;
        close_backend(&conn, &bus_name, &object_path, ADDRESSBOOK_IFACE).await;
        if let Some(found) = book_result? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
async fn lookup_in_open_addressbook(
    conn: &Connection,
    deadline: Instant,
    bus_name: &str,
    object_path: &str,
    contact_id: &str,
    email_sexp: &str,
    any_field_sexp: &str,
    max_note_chars: usize,
    used_bytes: &mut usize,
) -> Result<Option<ContactRecord>> {
    if let Ok(reply) = call_eds(
        conn,
        deadline,
        "AddressBook GetContact",
        bus_name,
        object_path,
        ADDRESSBOOK_IFACE,
        "GetContact",
        &(contact_id,),
    )
    .await
    {
        let _ = enforce_message_budget(&reply, *used_bytes)?;
        if let Ok(vcard) = reply.body().deserialize::<String>() {
            *used_bytes = enforce_payload_budget(std::slice::from_ref(&vcard), *used_bytes)?;
            if !vcard.trim().is_empty()
                && let Some(found) = find_eds_contact_exact(&[vcard], contact_id, max_note_chars)
            {
                return Ok(Some(found));
            }
        }
    }

    for sexp in [email_sexp, any_field_sexp] {
        let reply = call_eds(
            conn,
            deadline,
            "AddressBook GetContactList",
            bus_name,
            object_path,
            ADDRESSBOOK_IFACE,
            "GetContactList",
            &(sexp,),
        )
        .await?;
        let _ = enforce_message_budget(&reply, *used_bytes)?;
        let vcards: Vec<String> = reply.body().deserialize().map_err(|err| {
            FolioError::Parse(format!(
                "invalid EDS AddressBook GetContactList reply: {}",
                sanitize_single_line(&err.to_string(), 200)
            ))
        })?;
        *used_bytes = enforce_payload_budget(&vcards, *used_bytes)?;
        if let Some(found) = find_eds_contact_exact(&vcards, contact_id, max_note_chars) {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

async fn open_addressbook(
    conn: &Connection,
    deadline: Instant,
    factory_bus: &str,
    source_uid: &str,
) -> Result<(String, String)> {
    let open_reply = call_eds(
        conn,
        deadline,
        "OpenAddressBook",
        factory_bus,
        ADDRESSBOOK_FACTORY_PATH,
        ADDRESSBOOK_FACTORY_IFACE,
        "OpenAddressBook",
        &(source_uid,),
    )
    .await?;

    let _ = enforce_message_budget(&open_reply, 0)?;
    let (object_path, bus_name): (String, String) =
        open_reply.body().deserialize().map_err(|err| {
            FolioError::Parse(format!(
                "invalid EDS OpenAddressBook reply: {}",
                sanitize_single_line(&err.to_string(), 200)
            ))
        })?;
    validate_eds_backend_target(&object_path, &bus_name)?;

    if let Err(err) = call_eds(
        conn,
        deadline,
        "AddressBook Open",
        &bus_name,
        &object_path,
        ADDRESSBOOK_IFACE,
        "Open",
        &(),
    )
    .await
    {
        close_backend(conn, &bus_name, &object_path, ADDRESSBOOK_IFACE).await;
        return Err(err);
    }

    Ok((object_path, bus_name))
}

fn extract_source_pairs(objects: &ManagedObjects) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for interfaces in objects.values() {
        let Some(source_props) = interfaces.get(SOURCE_IFACE) else {
            continue;
        };
        let Some(uid) = source_props
            .get("UID")
            .and_then(|v| <&str>::try_from(v).ok())
            .map(ToString::to_string)
        else {
            continue;
        };
        let Some(data) = source_props
            .get("Data")
            .and_then(|v| <&str>::try_from(v).ok())
            .map(ToString::to_string)
        else {
            continue;
        };
        pairs.push((uid, data));
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn str_val(s: &str) -> OwnedValue {
        OwnedValue::try_from(zbus::zvariant::Value::from(s)).expect("owned str")
    }

    #[test]
    fn extracts_source_uid_and_data_from_managed_objects() {
        let path = OwnedObjectPath::try_from("/org/gnome/evolution/dataserver/SourceManager/S1")
            .expect("path");
        let props = HashMap::from([
            ("UID".into(), str_val("system-calendar")),
            (
                "Data".into(),
                str_val("[Data Source]\nDisplayName=Personal\n[Calendar]\nBackendName=local\n"),
            ),
        ]);
        let objects = HashMap::from([(path, HashMap::from([(SOURCE_IFACE.into(), props)]))]);

        let pairs = extract_source_pairs(&objects);
        assert_eq!(pairs.len(), 1);
        let catalog = parse_eds_catalog(&pairs);
        assert_eq!(catalog.calendars.len(), 1);
        assert_eq!(catalog.calendars[0].uid, "system-calendar");
        assert_eq!(catalog.calendars[0].display_name, "Personal");
    }
}
