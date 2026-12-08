//! Linux GNOME Online Accounts (`org.gnome.OnlineAccounts`) D-Bus discovery and token broker.
//!
//! Uses pure-Rust `zbus` over the user's D-Bus session bus so no C `libgoa`/`glib` build
//! dependencies are needed. Tokens are fetched on demand and never persisted or logged.

use std::collections::HashMap;

use zbus::Connection;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

use crate::error::{FolioError, Result};
use crate::model::{
    AccountCapabilities, AccountSource, AccountSummary, AuthMethod, HttpEndpoint, ImapEndpoint,
};
use crate::sanitize::SecretString;

const GOA_BUS_NAME: &str = "org.gnome.OnlineAccounts";
const GOA_ROOT_PATH: &str = "/org/gnome/OnlineAccounts";
const OBJECT_MANAGER_IFACE: &str = "org.freedesktop.DBus.ObjectManager";
const ACCOUNT_IFACE: &str = "org.gnome.OnlineAccounts.Account";
const MAIL_IFACE: &str = "org.gnome.OnlineAccounts.Mail";
const CALENDAR_IFACE: &str = "org.gnome.OnlineAccounts.Calendar";
const CONTACTS_IFACE: &str = "org.gnome.OnlineAccounts.Contacts";
const OAUTH2_IFACE: &str = "org.gnome.OnlineAccounts.OAuth2Based";
const PASSWORD_IFACE: &str = "org.gnome.OnlineAccounts.PasswordBased";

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

/// Internal metadata for a discovered GNOME Online Account (no secrets stored).
#[derive(Debug, Clone)]
pub struct GoaAccountRecord {
    /// Public summary.
    pub summary: AccountSummary,
    /// D-Bus object path (e.g. `/org/gnome/OnlineAccounts/Accounts/account_...`).
    pub object_path: String,
    /// Supported GOA authentication interface.
    pub auth_kind: GoaAuthKind,
    /// IMAP host/port/TLS/username metadata if Mail is enabled.
    pub imap_host: Option<String>,
    pub imap_port: u16,
    pub imap_use_tls: bool,
    pub imap_username: Option<String>,
    /// CalDAV URI if Calendar is enabled.
    pub caldav_url: Option<String>,
    /// CardDAV URI if Contacts is enabled.
    pub carddav_url: Option<String>,
    /// Whether this is a Google account with Tasks (`TodoDisabled == false`).
    pub google_tasks_enabled: bool,
}

/// Discovers all accounts currently registered with GNOME Online Accounts.
pub async fn discover_accounts() -> Result<Vec<GoaAccountRecord>> {
    let conn = Connection::session()
        .await
        .map_err(|err| FolioError::Backend(format!("failed to connect to session D-Bus: {err}")))?;

    let reply = conn
        .call_method(
            Some(GOA_BUS_NAME),
            GOA_ROOT_PATH,
            Some(OBJECT_MANAGER_IFACE),
            "GetManagedObjects",
            &(),
        )
        .await
        .map_err(|err| {
            FolioError::Backend(format!(
                "GNOME Online Accounts D-Bus call failed (is goa-daemon running?): {err}"
            ))
        })?;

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

/// Resolves a fresh CalDAV HTTP endpoint and credential for a discovered GOA account.
pub async fn resolve_caldav(account: &GoaAccountRecord) -> Result<HttpEndpoint> {
    let base_url = account
        .caldav_url
        .clone()
        .ok_or_else(|| FolioError::UnsupportedCapability {
            account: account.summary.id.clone(),
            capability: "calendar",
        })?;
    let username = account
        .summary
        .email
        .clone()
        .or_else(|| account.imap_username.clone())
        .unwrap_or_default();
    let auth = fetch_auth(account, &username, "password").await?;
    Ok(HttpEndpoint { base_url, auth })
}

/// Resolves a fresh CardDAV HTTP endpoint and credential for a discovered GOA account.
pub async fn resolve_carddav(account: &GoaAccountRecord) -> Result<HttpEndpoint> {
    let base_url =
        account
            .carddav_url
            .clone()
            .ok_or_else(|| FolioError::UnsupportedCapability {
                account: account.summary.id.clone(),
                capability: "contacts",
            })?;
    let username = account
        .summary
        .email
        .clone()
        .or_else(|| account.imap_username.clone())
        .unwrap_or_default();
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
    let conn = Connection::session()
        .await
        .map_err(|err| FolioError::Backend(format!("session D-Bus connect failed: {err}")))?;

    match account.auth_kind {
        GoaAuthKind::OAuth2 => {
            let reply = conn
                .call_method(
                    Some(GOA_BUS_NAME),
                    account.object_path.as_str(),
                    Some(OAUTH2_IFACE),
                    "GetAccessToken",
                    &(),
                )
                .await
                .map_err(|err| {
                    FolioError::Backend(format!(
                        "GOA GetAccessToken failed for '{}' (is your desktop keyring unlocked?): {err}",
                        account.summary.id
                    ))
                })?;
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
            let reply = conn
                .call_method(
                    Some(GOA_BUS_NAME),
                    account.object_path.as_str(),
                    Some(PASSWORD_IFACE),
                    "GetPassword",
                    &(password_id,),
                )
                .await
                .map_err(|err| {
                    FolioError::Backend(format!(
                        "GOA GetPassword('{password_id}') failed for '{}': {err}",
                        account.summary.id
                    ))
                })?;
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

fn parse_goa_object(
    object_path: &str,
    interfaces: &HashMap<String, HashMap<String, OwnedValue>>,
) -> Option<GoaAccountRecord> {
    let account_props = interfaces.get(ACCOUNT_IFACE)?;
    let id = prop_str(account_props, "Id")?;
    let provider_type = prop_str(account_props, "ProviderType").unwrap_or_else(|| "unknown".into());
    let provider_name =
        prop_str(account_props, "ProviderName").unwrap_or_else(|| provider_type.clone());
    let presentation = prop_str(account_props, "PresentationIdentity");
    let attention_needed = prop_bool(account_props, "AttentionNeeded").unwrap_or(false);
    let mail_disabled = prop_bool(account_props, "MailDisabled").unwrap_or(true);
    let cal_disabled = prop_bool(account_props, "CalendarDisabled").unwrap_or(true);
    let contacts_disabled = prop_bool(account_props, "ContactsDisabled").unwrap_or(true);
    let todo_disabled = prop_bool(account_props, "TodoDisabled").unwrap_or(true);

    let mail_props = interfaces.get(MAIL_IFACE);
    let (imap_host, imap_port, imap_use_tls, imap_username, mail_email) =
        parse_mail_props(mail_props, mail_disabled);

    let caldav_url = if cal_disabled {
        None
    } else {
        interfaces
            .get(CALENDAR_IFACE)
            .and_then(|p| prop_str(p, "Uri"))
            .filter(|u| !u.is_empty())
    };
    let carddav_url = if contacts_disabled {
        None
    } else {
        interfaces
            .get(CONTACTS_IFACE)
            .and_then(|p| prop_str(p, "Uri"))
            .filter(|u| !u.is_empty())
    };

    let auth_kind = if interfaces.contains_key(OAUTH2_IFACE) {
        GoaAuthKind::OAuth2
    } else if interfaces.contains_key(PASSWORD_IFACE) {
        GoaAuthKind::Password
    } else {
        GoaAuthKind::None
    };
    let google_tasks_enabled = provider_type.eq_ignore_ascii_case("google")
        && !todo_disabled
        && auth_kind == GoaAuthKind::OAuth2;

    let email = mail_email.or(presentation.clone());
    let name = match &email {
        Some(addr) => format!("{provider_name} ({addr})"),
        None => provider_name,
    };

    let capabilities = AccountCapabilities {
        mail: imap_host.is_some(),
        calendar: caldav_url.is_some(),
        contacts: carddav_url.is_some(),
        tasks: google_tasks_enabled || caldav_url.is_some(),
    };

    Some(GoaAccountRecord {
        summary: AccountSummary {
            id,
            name,
            provider: provider_type,
            email,
            source: AccountSource::GnomeOnlineAccounts,
            attention_needed,
            capabilities,
        },
        object_path: object_path.to_string(),
        auth_kind,
        imap_host,
        imap_port,
        imap_use_tls,
        imap_username,
        caldav_url,
        carddav_url,
        google_tasks_enabled,
    })
}

fn parse_mail_props(
    mail_props: Option<&HashMap<String, OwnedValue>>,
    mail_disabled: bool,
) -> (Option<String>, u16, bool, Option<String>, Option<String>) {
    let Some(props) = mail_props else {
        return (None, 993, true, None, None);
    };
    let email = prop_str(props, "EmailAddress").filter(|s| !s.is_empty());
    let supported = prop_bool(props, "ImapSupported").unwrap_or(false);
    if mail_disabled || !supported {
        return (None, 993, true, None, email);
    }
    let raw_host = prop_str(props, "ImapHost").filter(|s| !s.is_empty());
    let use_ssl = prop_bool(props, "ImapUseSsl").unwrap_or(true);
    let username = prop_str(props, "ImapUserName").filter(|s| !s.is_empty());
    let (host, port) = match raw_host {
        Some(h) => split_host_port(&h, if use_ssl { 993 } else { 143 }),
        None => (None, 993),
    };
    (host, port, use_ssl, username, email)
}

/// Splits an optional `host:port` string while preserving bare hostnames and IPv6 literals.
#[must_use]
pub fn split_host_port(raw: &str, default_port: u16) -> (Option<String>, u16) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, default_port);
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (Some(h.to_string()), port);
    }
    (Some(trimmed.to_string()), default_port)
}

fn prop_str(props: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    let val = props.get(key)?;
    <&str>::try_from(val).ok().map(ToString::to_string)
}

fn prop_bool(props: &HashMap<String, OwnedValue>, key: &str) -> Option<bool> {
    let val = props.get(key)?;
    bool::try_from(val).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_host_and_optional_port() {
        assert_eq!(
            split_host_port("imap.gmail.com", 993),
            (Some("imap.gmail.com".to_string()), 993)
        );
        assert_eq!(
            split_host_port("mail.example.com:1993", 993),
            (Some("mail.example.com".to_string()), 1993)
        );
        assert_eq!(split_host_port("   ", 993), (None, 993));
    }
}
