//! Native Linux KDE Plasma account discovery (`KAccounts` + `Akonadi`) and
//! pure-Rust D-Bus credential resolution (`signond` + `KWallet 5/6`).
//!
//! Pure `accounts.db` SQLite and `KConfig` (`akonadi_*rc`, `mailtransports`) parsers
//! compile and are verified on Linux, macOS, and Windows; only the `zbus` D-Bus credential
//! brokers (`kwallet`, `signon`) are Linux-only.

pub mod akonadi;
pub mod kaccounts;
pub mod kconfig;
#[cfg(target_os = "linux")]
pub mod kwallet;
mod mailtransport;
#[cfg(target_os = "linux")]
pub mod signon;

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use crate::accounts::validate_dav_base_url;
#[cfg(target_os = "linux")]
use crate::error::{FolioError, Result};
#[cfg(target_os = "linux")]
use crate::keyring_store;
use crate::model::AccountSummary;
#[cfg(target_os = "linux")]
use crate::model::{AuthMethod, HttpEndpoint, ImapEndpoint, SmtpEndpoint};

/// Google Tasks REST v1 base URL (used for `KAccounts` Google accounts with Tasks enabled).
pub const GOOGLE_TASKS_BASE_URL: &str = "https://tasks.googleapis.com/tasks/v1";

/// `SignonD` credential reference discovered from `libaccounts-glib/accounts.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignonSpec {
    /// Numeric `CredentialsId` inside `signond`.
    pub credentials_id: u32,
    /// Authentication method (e.g. `"oauth2"` or `"password"`).
    pub method: String,
    /// Authentication mechanism (e.g. `"web_server"`, `"user_agent"`, `"password"`).
    pub mechanism: String,
    /// Non-secret OAuth2 parameters forwarded to `AuthSession.process`.
    pub oauth_params: BTreeMap<String, String>,
}

/// `KWallet` folder and candidate key lookup specification for an Akonadi resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KWalletKeySpec {
    /// Candidate `KWallet` folders checked in order (e.g. `["imap", "Passwords"]`).
    pub folders: Vec<String>,
    /// Candidate key names checked in order (e.g. `["akonadi_imap_resource_0rc", "akonadi_imap_resource_0"]`).
    pub keys: Vec<String>,
}

/// How live credentials are resolved on demand for a discovered KDE account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdeAuthSource {
    /// Accounts-SSO `signond` D-Bus token/password broker (`KAccounts`).
    Signon(SignonSpec),
    /// KDE `KWallet` D-Bus password lookup (Akonadi resources), with optional OS keyring fallback.
    KWallet {
        /// Primary `KWallet` spec for IMAP/CalDAV/CardDAV.
        primary: KWalletKeySpec,
        /// Optional separate `KWallet` spec for matched `mailtransports` SMTP credentials.
        smtp: Option<KWalletKeySpec>,
    },
    /// Fallback to `folio-mcp secret set <account_id>` OS keyring entries when no `CredentialsId` is set.
    KeyringOnly,
}

/// SMTP transport metadata discovered alongside a KDE account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdeSmtpConfig {
    /// SMTP hostname.
    pub host: String,
    /// SMTP port (`465` implicit TLS or `587` STARTTLS).
    pub port: u16,
    /// Use implicit TLS on connect when `true`, otherwise `STARTTLS`.
    pub use_implicit_tls: bool,
    /// Optional SMTP login username.
    pub username: Option<String>,
}

/// Internal metadata for a discovered KDE `KAccounts` or Akonadi account (secret-free).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdeAccountRecord {
    /// Public secret-free account summary.
    pub summary: AccountSummary,
    /// On-demand credential broker descriptor.
    pub auth_source: KdeAuthSource,
    /// IMAP server host if mail is supported.
    pub imap_host: Option<String>,
    /// IMAP TCP port (typically `993`).
    pub imap_port: u16,
    /// Whether IMAP uses TLS.
    pub imap_use_tls: bool,
    /// IMAP username.
    pub imap_username: Option<String>,
    /// Optional SMTP config for `--allow-send`.
    pub smtp: Option<KdeSmtpConfig>,
    /// CalDAV base URL if calendar is supported.
    pub caldav_url: Option<String>,
    /// CardDAV base URL if contacts are supported.
    pub carddav_url: Option<String>,
    /// Username for CalDAV/CardDAV HTTP auth.
    pub dav_username: Option<String>,
    /// Whether Google Tasks REST API is enabled on this account.
    pub google_tasks_enabled: bool,
}

/// Returns the default KDE configuration directory (`$XDG_CONFIG_HOME` or `~/.config`).
#[must_use]
pub fn default_kde_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg));
    }
    dirs::config_dir()
}

/// Discovers KDE `KAccounts` and Akonadi accounts from a specific config root directory.
///
/// Merges `libaccounts-glib/accounts.db` and `akonadi_*rc` resources deterministically,
/// deduplicating by account ID.
#[must_use]
pub fn discover_accounts_from_config_dir(config_dir: &Path) -> Vec<KdeAccountRecord> {
    let mut records = Vec::new();
    let mut seen_ids = HashSet::new();

    let db_path = config_dir.join("libaccounts-glib").join("accounts.db");
    match kaccounts::discover_kaccounts_from_db(&db_path) {
        Ok(list) => {
            for rec in list {
                if seen_ids.insert(rec.summary.id.to_ascii_lowercase()) {
                    records.push(rec);
                }
            }
        }
        Err(err) => {
            tracing::debug!("KDE KAccounts DB unavailable: {err}");
        }
    }

    for rec in akonadi::discover_akonadi_from_dir(config_dir) {
        if seen_ids.insert(rec.summary.id.to_ascii_lowercase()) {
            records.push(rec);
        }
    }

    records.sort_by(|a, b| a.summary.id.cmp(&b.summary.id));
    records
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

/// Discovers KDE `KAccounts` and Akonadi accounts from the current user's `$XDG_CONFIG_HOME`.
#[cfg(target_os = "linux")]
#[must_use]
pub fn discover_accounts() -> Vec<KdeAccountRecord> {
    let Some(dir) = default_kde_config_dir() else {
        return Vec::new();
    };
    discover_accounts_from_config_dir(&dir)
}

/// Resolves a fresh IMAP endpoint and live credential for a discovered KDE account.
#[cfg(target_os = "linux")]
pub async fn resolve_imap(account: &KdeAccountRecord) -> Result<ImapEndpoint> {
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
            FolioError::Config(format!(
                "KDE account '{}' has no IMAP username or email",
                account.summary.id
            ))
        })?;
    let auth = resolve_kde_auth(account, &username, &["imap"], false).await?;
    Ok(ImapEndpoint {
        host,
        port: account.imap_port,
        use_tls: account.imap_use_tls,
        auth,
    })
}

/// Resolves a fresh SMTP endpoint and live credential for a discovered KDE account.
#[cfg(target_os = "linux")]
pub async fn resolve_smtp(account: &KdeAccountRecord) -> Result<SmtpEndpoint> {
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
            FolioError::Config(format!(
                "KDE account '{}' has no sender email address for SMTP",
                account.summary.id
            ))
        })?;
    let username = smtp
        .username
        .clone()
        .unwrap_or_else(|| from_address.clone());
    let auth = resolve_kde_auth(account, &username, &["smtp", "imap"], true).await?;
    Ok(SmtpEndpoint {
        host: smtp.host.clone(),
        port: smtp.port,
        use_implicit_tls: smtp.use_implicit_tls,
        from_address,
        auth,
    })
}

/// Resolves a fresh CalDAV HTTP endpoint and live credential for a discovered KDE account.
#[cfg(target_os = "linux")]
pub async fn resolve_caldav(account: &KdeAccountRecord) -> Result<HttpEndpoint> {
    resolve_dav(
        account,
        account.caldav_url.as_deref(),
        "calendar",
        &["caldav", "imap"],
    )
    .await
}

/// Resolves a fresh CardDAV HTTP endpoint and live credential for a discovered KDE account.
#[cfg(target_os = "linux")]
pub async fn resolve_carddav(account: &KdeAccountRecord) -> Result<HttpEndpoint> {
    resolve_dav(
        account,
        account.carddav_url.as_deref(),
        "contacts",
        &["carddav", "caldav", "imap"],
    )
    .await
}

/// Resolves a fresh Tasks endpoint (Google Tasks REST API for Google `KAccounts`, else CalDAV).
#[cfg(target_os = "linux")]
pub async fn resolve_tasks(account: &KdeAccountRecord) -> Result<(HttpEndpoint, bool)> {
    if account.google_tasks_enabled {
        let username = account.summary.email.clone().unwrap_or_default();
        let auth = resolve_kde_auth(account, &username, &["caldav", "imap"], false).await?;
        return Ok((
            HttpEndpoint {
                base_url: GOOGLE_TASKS_BASE_URL.to_string(),
                auth,
            },
            true,
        ));
    }
    let ep = resolve_caldav(account).await?;
    Ok((ep, false))
}

#[cfg(target_os = "linux")]
async fn resolve_dav(
    account: &KdeAccountRecord,
    raw_url: Option<&str>,
    capability: &'static str,
    keyring_services: &[&str],
) -> Result<HttpEndpoint> {
    let url = raw_url.ok_or_else(|| FolioError::UnsupportedCapability {
        account: account.summary.id.clone(),
        capability,
    })?;
    let base_url = validate_dav_base_url(url)?;
    let username = account
        .dav_username
        .clone()
        .or_else(|| account.summary.email.clone())
        .or_else(|| account.imap_username.clone())
        .unwrap_or_default();
    let auth = resolve_kde_auth(account, &username, keyring_services, false).await?;
    Ok(HttpEndpoint { base_url, auth })
}

#[cfg(target_os = "linux")]
async fn resolve_kde_auth(
    account: &KdeAccountRecord,
    username: &str,
    keyring_services: &[&str],
    prefer_smtp_wallet: bool,
) -> Result<AuthMethod> {
    match &account.auth_source {
        KdeAuthSource::Signon(spec) => signon::fetch_signon_auth(spec, username).await,
        KdeAuthSource::KWallet { primary, smtp } => {
            let wallet_spec = if prefer_smtp_wallet {
                smtp.as_ref().unwrap_or(primary)
            } else {
                primary
            };
            match kwallet::read_password_from_kwallet(wallet_spec).await {
                Ok(Some(password)) => Ok(AuthMethod::Password {
                    username: username.to_string(),
                    password,
                }),
                Ok(None) => {
                    let password = keyring_store::get_secret_with_fallbacks_async(
                        &account.summary.id,
                        keyring_services,
                    )
                    .await
                    .map_err(|_| {
                        FolioError::Backend(format!(
                            "no KWallet or OS keyring password found for KDE account '{}' \
                             (store one in KWallet or run `folio-mcp secret set {} --service {}`)",
                            account.summary.id, account.summary.id, keyring_services[0]
                        ))
                    })?;
                    Ok(AuthMethod::Password {
                        username: username.to_string(),
                        password,
                    })
                }
                Err(err) => Err(err),
            }
        }
        KdeAuthSource::KeyringOnly => {
            let password = keyring_store::get_secret_with_fallbacks_async(
                &account.summary.id,
                keyring_services,
            )
            .await?;
            Ok(AuthMethod::Password {
                username: username.to_string(),
                password,
            })
        }
    }
}
