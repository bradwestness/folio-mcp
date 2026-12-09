//! Linux GNOME Online Accounts (`org.gnome.OnlineAccounts`) D-Bus discovery and token broker.
//!
//! Uses pure-Rust `zbus` over the user's D-Bus session bus so no C `libgoa`/`glib` build
//! dependencies are needed. Tokens are fetched on demand and never persisted or logged.

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use zbus::Connection;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

pub use crate::accounts::goa_parse::split_host_port;
use crate::accounts::goa_parse::{dav_username, parse_goa_object};
use crate::accounts::validate_dav_base_url;
use crate::error::{FolioError, Result};
use crate::model::{AccountSummary, AuthMethod, HttpEndpoint, ImapEndpoint, SmtpEndpoint};
use crate::sanitize::SecretString;

const GOA_BUS_NAME: &str = "org.gnome.OnlineAccounts";
const GOA_ROOT_PATH: &str = "/org/gnome/OnlineAccounts";
const OBJECT_MANAGER_IFACE: &str = "org.freedesktop.DBus.ObjectManager";
const OAUTH2_IFACE: &str = "org.gnome.OnlineAccounts.OAuth2Based";
const PASSWORD_IFACE: &str = "org.gnome.OnlineAccounts.PasswordBased";

/// Upper bound on D-Bus session connection and GOA method calls so a stalled
/// `goa-daemon` or locked desktop keyring modal cannot wedge the MCP server.
const GOA_DBUS_TIMEOUT: Duration = Duration::from_secs(15);

/// Google Tasks REST v1 base URL (used when GOA Google account has `TodoDisabled = false`).
pub const GOOGLE_TASKS_BASE_URL: &str = "https://tasks.googleapis.com/tasks/v1";

type ManagedObjects = HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>>;

/// Authentication interface advertised by a GNOME Online Account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoaAuthKind {
    /// `org.gnome.OnlineAccounts.OAuth2Based`.
    OAuth2,
    /// `org.gnome.OnlineAccounts.PasswordBased`.
    Password,
    /// No supported auth interface.
    None,
}

/// SMTP metadata advertised by a GNOME Online Account.
#[derive(Debug, Clone)]
pub struct GoaSmtpConfig {
    /// SMTP hostname.
    pub host: String,
    /// SMTP port (`465` implicit TLS or `587` STARTTLS).
    pub port: u16,
    /// Use implicit TLS on connect when `true`, otherwise `STARTTLS`.
    pub use_implicit_tls: bool,
    /// Optional SMTP username.
    pub username: Option<String>,
}

/// Internal metadata for a discovered GNOME Online Account (no secrets stored).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct GoaAccountRecord {
    /// Public summary.
    pub summary: AccountSummary,
    /// D-Bus object path (e.g. `/org/gnome/OnlineAccounts/Accounts/account_...`).
    pub object_path: String,
    /// Supported GOA authentication interface.
    pub auth_kind: GoaAuthKind,
    /// Underlying `Account.Identity` (often the login username for `PasswordBased` WebDAV/Nextcloud).
    pub identity: Option<String>,
    /// IMAP host/port/TLS/username metadata if Mail is enabled.
    pub imap_host: Option<String>,
    pub imap_port: u16,
    pub imap_use_tls: bool,
    pub imap_username: Option<String>,
    /// Optional SMTP metadata if outgoing mail is supported.
    pub smtp: Option<GoaSmtpConfig>,
    /// CalDAV URI if Calendar is enabled.
    pub caldav_url: Option<String>,
    /// CardDAV URI if Contacts is enabled.
    pub carddav_url: Option<String>,
    /// Whether Calendar is explicitly disabled on the GOA account (`CalendarDisabled = true`).
    pub calendar_disabled: bool,
    /// Whether Contacts is explicitly disabled on the GOA account (`ContactsDisabled = true`).
    pub contacts_disabled: bool,
    /// Whether this is a Google account with Tasks (`TodoDisabled == false`).
    pub google_tasks_enabled: bool,
}

async fn with_goa_timeout<T, E, F>(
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
                "GNOME Online Accounts D-Bus {stage} timed out after {}s",
                timeout.as_secs()
            ))
        })?
        .map_err(map_err)
}

async fn connect_session() -> Result<Connection> {
    let builder = zbus::connection::Builder::session()
        .map_err(|err| FolioError::Backend(format!("failed to configure session D-Bus: {err}")))?
        .method_timeout(GOA_DBUS_TIMEOUT);
    with_goa_timeout(
        GOA_DBUS_TIMEOUT,
        "session connect",
        builder.build(),
        |err| FolioError::Backend(format!("failed to connect to session D-Bus: {err}")),
    )
    .await
}

/// Discovers all accounts currently registered with GNOME Online Accounts.
pub async fn discover_accounts() -> Result<Vec<GoaAccountRecord>> {
    let conn = connect_session().await?;

    let reply = with_goa_timeout(
        GOA_DBUS_TIMEOUT,
        "GetManagedObjects",
        conn.call_method(
            Some(GOA_BUS_NAME),
            GOA_ROOT_PATH,
            Some(OBJECT_MANAGER_IFACE),
            "GetManagedObjects",
            &(),
        ),
        |err| {
            FolioError::Backend(format!(
                "GNOME Online Accounts D-Bus call failed (is goa-daemon running?): {err}"
            ))
        },
    )
    .await?;

    let objects: ManagedObjects = reply.body().deserialize().map_err(|err| {
        FolioError::Parse(format!(
            "failed to decode GOA GetManagedObjects reply: {err}"
        ))
    })?;

    let mut accounts = Vec::new();
    for (path, interfaces) in objects {
        if let Some(record) = parse_goa_object(path.as_str(), &interfaces) {
            accounts.push(record);
        }
    }
    accounts.sort_by(|a, b| a.summary.id.cmp(&b.summary.id));
    Ok(accounts)
}

/// Resolves a fresh IMAP endpoint and credential for a discovered GOA account.
pub async fn resolve_imap(account: &GoaAccountRecord) -> Result<ImapEndpoint> {
    let host = account
        .imap_host
        .clone()
        .ok_or_else(|| FolioError::UnsupportedCapability {
            account: account.summary.id.clone(),
            capability: "mail",
        })?;
    let username = account
        .imap_username
        .clone()
        .or_else(|| account.summary.email.clone())
        .ok_or_else(|| {
            FolioError::Backend(format!(
                "GOA account '{}' has no IMAP username or email",
                account.summary.id
            ))
        })?;
    let auth = fetch_auth(account, &username, "imap-password").await?;
    Ok(ImapEndpoint {
        host,
        port: account.imap_port,
        use_tls: account.imap_use_tls,
        auth,
    })
}

/// Resolves a fresh SMTP endpoint and credential for a discovered GOA account.
pub async fn resolve_smtp(account: &GoaAccountRecord) -> Result<SmtpEndpoint> {
    let smtp = account
        .smtp
        .as_ref()
        .ok_or_else(|| FolioError::UnsupportedCapability {
            account: account.summary.id.clone(),
            capability: "smtp",
        })?;
    let from_address = account
        .summary
        .email
        .clone()
        .or_else(|| smtp.username.clone())
        .or_else(|| account.imap_username.clone())
        .ok_or_else(|| {
            FolioError::Backend(format!(
                "GOA account '{}' has no sender email address for SMTP",
                account.summary.id
            ))
        })?;
    let username = smtp
        .username
        .clone()
        .unwrap_or_else(|| from_address.clone());
    let auth = fetch_auth(account, &username, "smtp-password").await?;
    Ok(SmtpEndpoint {
        host: smtp.host.clone(),
        port: smtp.port,
        use_implicit_tls: smtp.use_implicit_tls,
        from_address,
        auth,
    })
}

/// Resolves a fresh CalDAV HTTP endpoint and credential for a discovered GOA account.
pub async fn resolve_caldav(account: &GoaAccountRecord) -> Result<HttpEndpoint> {
    resolve_dav(account, account.caldav_url.as_deref(), "calendar").await
}

/// Resolves a fresh CardDAV HTTP endpoint and credential for a discovered GOA account.
pub async fn resolve_carddav(account: &GoaAccountRecord) -> Result<HttpEndpoint> {
    resolve_dav(account, account.carddav_url.as_deref(), "contacts").await
}

async fn resolve_dav(
    account: &GoaAccountRecord,
    url: Option<&str>,
    capability: &'static str,
) -> Result<HttpEndpoint> {
    let raw_url = url.ok_or_else(|| FolioError::UnsupportedCapability {
        account: account.summary.id.clone(),
        capability,
    })?;
    let base_url = validate_dav_base_url(raw_url)?;
    let username = dav_username(account);
    let auth = fetch_auth(account, &username, "password").await?;
    Ok(HttpEndpoint { base_url, auth })
}

/// Resolves a fresh Tasks endpoint (Google Tasks REST API for Google accounts, else CalDAV).
pub async fn resolve_tasks(account: &GoaAccountRecord) -> Result<(HttpEndpoint, bool)> {
    if account.google_tasks_enabled && account.auth_kind == GoaAuthKind::OAuth2 {
        let username = account.summary.email.clone().unwrap_or_default();
        let auth = fetch_auth(account, &username, "password").await?;
        return Ok((
            HttpEndpoint {
                base_url: GOOGLE_TASKS_BASE_URL.to_string(),
                auth,
            },
            true,
        ));
    }
    let endpoint = resolve_caldav(account).await?;
    Ok((endpoint, false))
}

async fn fetch_auth(
    account: &GoaAccountRecord,
    username: &str,
    password_id: &str,
) -> Result<AuthMethod> {
    match account.auth_kind {
        GoaAuthKind::OAuth2 => {
            let conn = connect_session().await?;
            let reply = with_goa_timeout(
                GOA_DBUS_TIMEOUT,
                "GetAccessToken",
                conn.call_method(
                    Some(GOA_BUS_NAME),
                    account.object_path.as_str(),
                    Some(OAUTH2_IFACE),
                    "GetAccessToken",
                    &(),
                ),
                |err| {
                    FolioError::Backend(format!(
                        "GOA GetAccessToken failed for '{}' (is your desktop keyring unlocked?): {err}",
                        account.summary.id
                    ))
                },
            )
            .await?;
            let (token, _expires_in): (String, i32) = reply
                .body()
                .deserialize()
                .map_err(|err| FolioError::Parse(format!("invalid GOA token response: {err}")))?;
            Ok(AuthMethod::OAuth2Bearer {
                username: username.to_string(),
                access_token: SecretString::new(token),
            })
        }
        GoaAuthKind::Password => {
            let conn = connect_session().await?;
            let reply = with_goa_timeout(
                GOA_DBUS_TIMEOUT,
                "GetPassword",
                conn.call_method(
                    Some(GOA_BUS_NAME),
                    account.object_path.as_str(),
                    Some(PASSWORD_IFACE),
                    "GetPassword",
                    &(password_id,),
                ),
                |err| {
                    FolioError::Backend(format!(
                        "GOA GetPassword('{password_id}') failed for '{}': {err}",
                        account.summary.id
                    ))
                },
            )
            .await?;
            let password: String = reply.body().deserialize().map_err(|err| {
                FolioError::Parse(format!("invalid GOA password response: {err}"))
            })?;
            Ok(AuthMethod::Password {
                username: username.to_string(),
                password: SecretString::new(password),
            })
        }
        GoaAuthKind::None => Err(FolioError::Backend(format!(
            "GOA account '{}' exposes neither OAuth2Based nor PasswordBased authentication",
            account.summary.id
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AccountCapabilities, AccountSource};

    fn sample_goa_record(caldav_url: Option<&str>, carddav_url: Option<&str>) -> GoaAccountRecord {
        GoaAccountRecord {
            summary: AccountSummary {
                id: "account_test".into(),
                name: "Test".into(),
                provider: "owncloud".into(),
                email: Some("alice@example.com".into()),
                source: AccountSource::GnomeOnlineAccounts,
                attention_needed: false,
                capabilities: AccountCapabilities::default(),
            },
            object_path: "/org/gnome/OnlineAccounts/Accounts/account_test".into(),
            auth_kind: GoaAuthKind::Password,
            identity: Some("alice".into()),
            imap_host: None,
            imap_port: 993,
            imap_use_tls: true,
            imap_username: None,
            smtp: None,
            caldav_url: caldav_url.map(ToString::to_string),
            carddav_url: carddav_url.map(ToString::to_string),
            calendar_disabled: caldav_url.is_none(),
            contacts_disabled: carddav_url.is_none(),
            google_tasks_enabled: false,
        }
    }

    #[tokio::test]
    async fn resolve_dav_rejects_plaintext_http_and_userinfo_before_dbus() {
        let http_acc = sample_goa_record(Some("http://dav.example.com/dav/"), None);
        let err = resolve_caldav(&http_acc)
            .await
            .expect_err("remote http must be rejected before D-Bus fetch");
        assert!(matches!(err, FolioError::Config(_)));

        let userinfo_acc =
            sample_goa_record(None, Some("https://alice:my-secret@dav.example.com/dav/"));
        let err = resolve_carddav(&userinfo_acc)
            .await
            .expect_err("embedded userinfo must be rejected before D-Bus fetch");
        assert!(matches!(err, FolioError::Config(_)));
        assert!(!err.to_string().contains("my-secret"));
    }

    #[tokio::test]
    async fn goa_timeout_wrapper_bounds_pending_calls_and_maps_results() {
        let timed_out = with_goa_timeout(
            Duration::from_millis(10),
            "GetAccessToken",
            std::future::pending::<std::result::Result<(), &'static str>>(),
            |err| FolioError::Backend(err.to_string()),
        )
        .await
        .expect_err("pending D-Bus call must time out");
        assert!(matches!(timed_out, FolioError::Backend(_)));
        assert!(timed_out.to_string().contains("GetAccessToken"));
        assert!(timed_out.to_string().contains("timed out"));

        let ok = with_goa_timeout(
            Duration::from_secs(1),
            "GetManagedObjects",
            std::future::ready(Ok::<_, &'static str>(42)),
            |err| FolioError::Backend(err.to_string()),
        )
        .await
        .expect("ready future must succeed");
        assert_eq!(ok, 42);

        let mapped = with_goa_timeout(
            Duration::from_secs(1),
            "GetPassword",
            std::future::ready(Err::<(), _>("dbus error")),
            |err| FolioError::Backend(format!("mapped: {err}")),
        )
        .await
        .expect_err("inner error must be mapped");
        assert!(matches!(mapped, FolioError::Backend(_)));
        assert!(mapped.to_string().contains("mapped: dbus error"));
    }

    #[tokio::test]
    async fn fetch_auth_rejects_none_auth_kind_without_dbus() {
        let mut acc = sample_goa_record(Some("https://dav.example.com/dav/"), None);
        acc.auth_kind = GoaAuthKind::None;
        let err = fetch_auth(&acc, "alice", "password")
            .await
            .expect_err("GoaAuthKind::None must fail immediately");
        assert!(matches!(err, FolioError::Backend(_)));
        assert!(
            err.to_string()
                .contains("neither OAuth2Based nor PasswordBased")
        );
    }
}
