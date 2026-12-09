//! Low-level `zbus` session connection, timeout/deadline guards, bus-name discovery,
//! and payload-budget enforcement for Linux Evolution Data Server (EDS).

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;
use zbus::Connection;

use crate::eds::MAX_EDS_PAYLOAD_BYTES;
use crate::eds::sexp::pick_eds_bus_name;
use crate::error::{FolioError, Result};
use crate::sanitize::sanitize_single_line;

const DBUS_BUS_NAME: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_IFACE: &str = "org.freedesktop.DBus";

/// Upper bound on any single EDS D-Bus connect or method call.
const EDS_DBUS_TIMEOUT: Duration = Duration::from_secs(15);
/// Overall deadline for multi-step EDS operations.
pub(crate) const EDS_OPERATION_DEADLINE: Duration = Duration::from_secs(30);
/// Short timeout for best-effort `Close()` cleanup calls.
const EDS_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) async fn connect_session(deadline: Instant) -> Result<Connection> {
    let timeout = remaining_timeout(deadline, "session connect")?;
    let builder = zbus::connection::Builder::session()
        .map_err(|err| FolioError::Backend(format!("failed to configure session D-Bus: {err}")))?
        .method_timeout(timeout);
    with_eds_timeout(timeout, "session connect", builder.build(), |err| {
        FolioError::Backend(format!(
            "failed to connect to session D-Bus for EDS: {}",
            sanitize_single_line(&err.to_string(), 200)
        ))
    })
    .await
}

pub(crate) async fn resolve_eds_bus_name(
    conn: &Connection,
    deadline: Instant,
    prefix: &str,
    default_name: &str,
) -> String {
    let mut names = Vec::new();
    for method in ["ListNames", "ListActivatableNames"] {
        if let Ok(reply) = call_eds(
            conn,
            deadline,
            method,
            DBUS_BUS_NAME,
            DBUS_PATH,
            DBUS_IFACE,
            method,
            &(),
        )
        .await
            && enforce_message_budget(&reply, 0).is_ok()
            && let Ok(batch) = reply.body().deserialize::<Vec<String>>()
        {
            names.extend(batch);
        }
    }
    pick_eds_bus_name(&names, prefix, default_name)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn call_eds<B: serde::Serialize + zbus::zvariant::DynamicType>(
    conn: &Connection,
    deadline: Instant,
    stage: &str,
    dest: &str,
    path: &str,
    iface: &str,
    method: &str,
    body: &B,
) -> Result<zbus::Message> {
    let timeout = remaining_timeout(deadline, stage)?;
    with_eds_timeout(
        timeout,
        stage,
        conn.call_method(Some(dest), path, Some(iface), method, body),
        |err| {
            FolioError::Backend(format!(
                "EDS D-Bus {stage} failed: {}",
                sanitize_single_line(&err.to_string(), 200)
            ))
        },
    )
    .await
}

pub(crate) async fn close_backend(
    conn: &Connection,
    bus_name: &str,
    object_path: &str,
    iface: &str,
) {
    let _ = tokio::time::timeout(
        EDS_CLOSE_TIMEOUT,
        conn.call_method(Some(bus_name), object_path, Some(iface), "Close", &()),
    )
    .await;
}

/// Rejects a D-Bus reply before deserialization if its raw wire size would push
/// the cumulative byte budget over [`MAX_EDS_PAYLOAD_BYTES`].
pub(crate) fn enforce_message_budget(reply: &zbus::Message, already_used: usize) -> Result<usize> {
    let total = already_used.saturating_add(reply.data().bytes().len());
    if total > MAX_EDS_PAYLOAD_BYTES {
        return Err(FolioError::Backend(format!(
            "EDS D-Bus payload exceeded maximum budget of {MAX_EDS_PAYLOAD_BYTES} bytes"
        )));
    }
    Ok(total)
}

/// Enforces [`MAX_EDS_PAYLOAD_BYTES`] on a deserialized string batch, charging both
/// each string's UTF-8 byte length and its `String` header overhead so arrays of empty
/// strings cannot bypass the memory budget. Returns the updated cumulative byte count.
pub(crate) fn enforce_payload_budget(items: &[String], already_used: usize) -> Result<usize> {
    let per_item_overhead = std::mem::size_of::<String>();
    let mut total = already_used;
    for item in items {
        total = total
            .saturating_add(per_item_overhead)
            .saturating_add(item.len());
        if total > MAX_EDS_PAYLOAD_BYTES {
            return Err(FolioError::Backend(format!(
                "EDS D-Bus payload exceeded maximum budget of {MAX_EDS_PAYLOAD_BYTES} bytes"
            )));
        }
    }
    Ok(total)
}

fn remaining_timeout(deadline: Instant, stage: &str) -> Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(FolioError::Backend(format!(
            "EDS D-Bus {stage} exceeded overall operation deadline"
        )));
    }
    Ok(deadline
        .saturating_duration_since(now)
        .min(EDS_DBUS_TIMEOUT))
}

async fn with_eds_timeout<T, E, F>(
    timeout: Duration,
    stage: &str,
    fut: F,
    map_err: impl FnOnce(E) -> FolioError,
) -> Result<T>
where
    F: Future<Output = std::result::Result<T, E>>,
{
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| {
            FolioError::Backend(format!(
                "EDS D-Bus {stage} timed out after {}s",
                timeout.as_secs().max(1)
            ))
        })?
        .map_err(map_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_budget_rejects_oversized_batches_and_empty_string_amplification() {
        let ok = vec!["a".repeat(1024); 4];
        let used = enforce_payload_budget(&ok, 0).expect("small batch fits");
        assert_eq!(used, 4 * (1024 + std::mem::size_of::<String>()));

        let too_big = vec!["a".repeat(1024 * 1024); 17];
        let err = enforce_payload_budget(&too_big, 0).expect_err("must reject > 16 MiB");
        assert!(matches!(err, FolioError::Backend(_)));

        // Many empty strings must still be charged per-element String overhead.
        let empty_count = (MAX_EDS_PAYLOAD_BYTES / std::mem::size_of::<String>()) + 1;
        let many_empty = vec![String::new(); empty_count];
        let empty_err = enforce_payload_budget(&many_empty, 0)
            .expect_err("empty-string array must not bypass budget");
        assert!(matches!(empty_err, FolioError::Backend(_)));
    }

    #[test]
    fn message_budget_rejects_oversized_wire_reply_before_deserialization() {
        let small = zbus::Message::method_call("/org/example/Test", "Ping")
            .expect("builder")
            .build(&("hello",))
            .expect("small message");
        let small_total = enforce_message_budget(&small, 0).expect("small message fits");
        assert!(small_total >= small.data().bytes().len());

        // Cumulative budget overflow must be caught before deserialize().
        let near_cap = MAX_EDS_PAYLOAD_BYTES.saturating_sub(small.data().bytes().len() / 2);
        let err = enforce_message_budget(&small, near_cap)
            .expect_err("cumulative message bytes > cap must fail");
        assert!(matches!(err, FolioError::Backend(_)));
    }

    #[tokio::test]
    async fn eds_timeout_wrapper_bounds_stalled_calls() {
        let err = with_eds_timeout(
            Duration::from_millis(10),
            "OpenCalendar",
            std::future::pending::<std::result::Result<(), &'static str>>(),
            |e| FolioError::Backend(e.to_string()),
        )
        .await
        .expect_err("must time out");
        assert!(err.to_string().contains("OpenCalendar"));
        assert!(err.to_string().contains("timed out"));
    }
}
