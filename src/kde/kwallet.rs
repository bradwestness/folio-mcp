//! Pure-Rust `zbus` D-Bus client for KDE `KWallet` (`kwalletd6` with `kwalletd5` fallback).
//!
//! Strictly read-only, token-blind, and non-blocking: checks `isOpen(wallet)` before opening
//! so a locked KDE wallet never pops up a blocking GUI unlock modal inside an MCP server.

use std::time::Duration;

use zbus::Connection;

use crate::error::{FolioError, Result};
use crate::kde::KWalletKeySpec;
use crate::sanitize::{SecretString, sanitize_single_line};

/// D-Bus service name and object path for KDE Plasma 6 `KWallet` daemon.
pub const KWALLET6_BUS: &str = "org.kde.kwalletd6";
/// Object path for Plasma 6 `KWallet` daemon.
pub const KWALLET6_PATH: &str = "/modules/kwalletd6";

/// D-Bus service name and object path for KDE Plasma 5 `KWallet` daemon.
pub const KWALLET5_BUS: &str = "org.kde.kwalletd5";
/// Object path for Plasma 5 `KWallet` daemon.
pub const KWALLET5_PATH: &str = "/modules/kwalletd5";

/// Shared `KWallet` D-Bus interface across Plasma 5 and 6.
pub const KWALLET_IFACE: &str = "org.kde.KWallet";

const KWALLET_APP_ID: &str = "folio-mcp";
const KWALLET_TIMEOUT: Duration = Duration::from_secs(15);
const KWALLET_CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum number of `KWallet` folders inspected during a single credential lookup.
pub const MAX_KWALLET_FOLDERS: usize = 8;
/// Maximum number of candidate keys inspected per folder during a single credential lookup.
pub const MAX_KWALLET_KEYS: usize = 32;

/// Non-blocking `KWallet` availability status reported by `folio-mcp doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KWalletStatus {
    /// Wallet daemon reachable and the default network wallet is unlocked.
    Open {
        /// Daemon version label (`kwalletd6` or `kwalletd5`).
        daemon: &'static str,
        /// Wallet name (e.g. `kdewallet`).
        wallet: String,
    },
    /// Wallet daemon reachable, but the default network wallet is locked.
    Locked {
        /// Daemon version label.
        daemon: &'static str,
        /// Wallet name.
        wallet: String,
    },
    /// Neither `kwalletd6` nor `kwalletd5` is running on the session bus.
    Unavailable,
}

impl KWalletStatus {
    /// Returns a concise human-readable summary for `folio-mcp doctor`.
    #[must_use]
    pub fn doctor_label(&self) -> String {
        match self {
            Self::Open { daemon, wallet } => format!("OK ({daemon}, wallet '{wallet}' open)"),
            Self::Locked { daemon, wallet } => {
                format!("Locked ({daemon}, unlock wallet '{wallet}' in KDE Plasma)")
            }
            Self::Unavailable => "Unavailable (kwalletd6/kwalletd5 not running)".to_string(),
        }
    }
}

/// Probes `KWallet` status non-blockingly over the user's session D-Bus.
pub async fn probe_kwallet_status() -> KWalletStatus {
    let Ok(conn) = connect_session().await else {
        return KWalletStatus::Unavailable;
    };
    probe_kwallet_status_with_connection(&conn, true).await
}

/// Probes `KWallet` status on an existing `zbus::Connection` (directly testable over peer D-Bus).
pub async fn probe_kwallet_status_with_connection(
    conn: &Connection,
    use_bus_names: bool,
) -> KWalletStatus {
    for (daemon, bus, path) in [
        ("kwalletd6", KWALLET6_BUS, KWALLET6_PATH),
        ("kwalletd5", KWALLET5_BUS, KWALLET5_PATH),
    ] {
        let dest = use_bus_names.then_some(bus);
        let Ok(wallet) = call_network_wallet(conn, dest, path).await else {
            continue;
        };
        let wallet_clean = sanitize_single_line(&wallet, 128);
        if wallet_clean.is_empty() {
            continue;
        }
        return match call_is_open(conn, dest, path, &wallet_clean).await {
            Ok(true) => KWalletStatus::Open {
                daemon,
                wallet: wallet_clean,
            },
            Ok(false) | Err(_) => KWalletStatus::Locked {
                daemon,
                wallet: wallet_clean,
            },
        };
    }
    KWalletStatus::Unavailable
}

/// Reads the first non-empty password matching `spec` (`folders` × `keys`) from `KWallet`
/// on the user's session D-Bus.
pub async fn read_password_from_kwallet(spec: &KWalletKeySpec) -> Result<Option<SecretString>> {
    let conn = connect_session().await?;
    read_password_with_connection(&conn, true, spec).await
}

/// Reads a password matching `spec` from `KWallet` on an existing `zbus::Connection`.
///
/// When `use_bus_names` is `false` (peer-to-peer test sockets), calls omit the D-Bus
/// destination bus name.
pub async fn read_password_with_connection(
    conn: &Connection,
    use_bus_names: bool,
    spec: &KWalletKeySpec,
) -> Result<Option<SecretString>> {
    let mut last_err: Option<FolioError> = None;
    for (bus, path) in [(KWALLET6_BUS, KWALLET6_PATH), (KWALLET5_BUS, KWALLET5_PATH)] {
        let dest = use_bus_names.then_some(bus);
        let wallet = match call_network_wallet(conn, dest, path).await {
            Ok(w) if !w.trim().is_empty() => w,
            Ok(_) => continue,
            Err(err) => {
                last_err = Some(err);
                continue;
            }
        };

        let is_open = call_is_open(conn, dest, path, &wallet).await?;
        if !is_open {
            let safe_wallet = sanitize_single_line(&wallet, 128);
            return Err(FolioError::Backend(format!(
                "KDE KWallet '{safe_wallet}' is locked; unlock it in KDE Plasma to access Akonadi credentials"
            )));
        }

        let handle = call_open(conn, dest, path, &wallet).await?;
        if handle < 0 {
            return Err(FolioError::Backend(
                "KDE KWallet denied access to open wallet".into(),
            ));
        }

        let found = lookup_in_open_wallet(conn, dest, path, handle, spec).await;
        let _ = call_close(conn, dest, path, handle).await;
        return found;
    }

    Err(last_err.unwrap_or_else(|| {
        FolioError::Backend("KDE KWallet daemon (kwalletd6/kwalletd5) is unavailable".into())
    }))
}

async fn lookup_in_open_wallet(
    conn: &Connection,
    dest: Option<&str>,
    path: &str,
    handle: i32,
    spec: &KWalletKeySpec,
) -> Result<Option<SecretString>> {
    for folder in spec.folders.iter().take(MAX_KWALLET_FOLDERS) {
        for key in spec.keys.iter().take(MAX_KWALLET_KEYS) {
            let pw = call_read_password(conn, dest, path, handle, folder, key).await?;
            if !pw.is_empty() {
                return Ok(Some(SecretString::new(pw)));
            }
        }
    }
    Ok(None)
}

async fn connect_session() -> Result<Connection> {
    let builder = zbus::connection::Builder::session().method_timeout(KWALLET_TIMEOUT);
    tokio::time::timeout(KWALLET_TIMEOUT, builder.build())
        .await
        .map_err(|_| {
            FolioError::Backend(format!(
                "KDE KWallet D-Bus session connect timed out after {}s",
                KWALLET_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|err| FolioError::Backend(format!("failed to connect to session D-Bus: {err}")))
}

async fn call_network_wallet(conn: &Connection, dest: Option<&str>, path: &str) -> Result<String> {
    let reply = tokio::time::timeout(
        KWALLET_TIMEOUT,
        conn.call_method(dest, path, Some(KWALLET_IFACE), "networkWallet", &()),
    )
    .await
    .map_err(|_| FolioError::Backend("KDE KWallet networkWallet timed out".into()))?
    .map_err(|err| FolioError::Backend(format!("KDE KWallet networkWallet failed: {err}")))?;
    reply
        .body()
        .deserialize()
        .map_err(|err| FolioError::Parse(format!("invalid KWallet networkWallet reply: {err}")))
}

async fn call_is_open(
    conn: &Connection,
    dest: Option<&str>,
    path: &str,
    wallet: &str,
) -> Result<bool> {
    let reply = tokio::time::timeout(
        KWALLET_TIMEOUT,
        conn.call_method(dest, path, Some(KWALLET_IFACE), "isOpen", &(wallet,)),
    )
    .await
    .map_err(|_| FolioError::Backend("KDE KWallet isOpen timed out".into()))?
    .map_err(|err| FolioError::Backend(format!("KDE KWallet isOpen failed: {err}")))?;
    reply
        .body()
        .deserialize()
        .map_err(|err| FolioError::Parse(format!("invalid KWallet isOpen reply: {err}")))
}

async fn call_open(conn: &Connection, dest: Option<&str>, path: &str, wallet: &str) -> Result<i32> {
    let reply = tokio::time::timeout(
        KWALLET_TIMEOUT,
        conn.call_method(
            dest,
            path,
            Some(KWALLET_IFACE),
            "open",
            &(wallet, 0i64, KWALLET_APP_ID),
        ),
    )
    .await
    .map_err(|_| FolioError::Backend("KDE KWallet open timed out".into()))?
    .map_err(|err| FolioError::Backend(format!("KDE KWallet open failed: {err}")))?;
    reply
        .body()
        .deserialize()
        .map_err(|err| FolioError::Parse(format!("invalid KWallet open reply: {err}")))
}

async fn call_read_password(
    conn: &Connection,
    dest: Option<&str>,
    path: &str,
    handle: i32,
    folder: &str,
    key: &str,
) -> Result<String> {
    let reply = tokio::time::timeout(
        KWALLET_TIMEOUT,
        conn.call_method(
            dest,
            path,
            Some(KWALLET_IFACE),
            "readPassword",
            &(handle, folder, key, KWALLET_APP_ID),
        ),
    )
    .await
    .map_err(|_| FolioError::Backend("KDE KWallet readPassword timed out".into()))?
    .map_err(|err| FolioError::Backend(format!("KDE KWallet readPassword failed: {err}")))?;
    reply
        .body()
        .deserialize()
        .map_err(|err| FolioError::Parse(format!("invalid KWallet readPassword reply: {err}")))
}

async fn call_close(conn: &Connection, dest: Option<&str>, path: &str, handle: i32) -> Result<i32> {
    let reply = tokio::time::timeout(
        KWALLET_CLOSE_TIMEOUT,
        conn.call_method(
            dest,
            path,
            Some(KWALLET_IFACE),
            "close",
            &(handle, false, KWALLET_APP_ID),
        ),
    )
    .await
    .map_err(|_| FolioError::Backend("KDE KWallet close timed out".into()))?
    .map_err(|err| FolioError::Backend(format!("KDE KWallet close failed: {err}")))?;
    reply
        .body()
        .deserialize()
        .map_err(|err| FolioError::Parse(format!("invalid KWallet close reply: {err}")))
}
