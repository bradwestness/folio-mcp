//! Unified cross-platform account discovery and credential resolution.
//!
//! Merges OS-native account brokers (GNOME Online Accounts on Linux; future EventKit/Contacts
//! on macOS and Outlook/Credential Manager on Windows) with manually configured accounts.

mod dispatch;
mod doctor;
#[cfg(target_os = "linux")]
pub mod goa;
#[cfg(target_os = "linux")]
mod goa_parse;
mod manual;

use url::{Host, Url};

pub use crate::accounts::doctor::DoctorReport;
use crate::accounts::manual::{
    manual_summary, resolve_manual_caldav, resolve_manual_carddav, resolve_manual_imap,
    resolve_manual_smtp,
};
use crate::config::{AppConfig, ManualAccountConfig};
use crate::error::{FolioError, Result};
use crate::model::{AccountSummary, HttpEndpoint, ImapEndpoint, SmtpEndpoint};

/// Discovered internal account entry linking public metadata to its backend resolver.
#[derive(Debug, Clone)]
pub(crate) enum DiscoveredAccount {
    #[cfg(target_os = "linux")]
    Goa(goa::GoaAccountRecord),
    #[cfg(target_os = "linux")]
    EdsLocal(AccountSummary),
    Manual(ManualAccountConfig),
}

impl DiscoveredAccount {
    fn summary(&self) -> AccountSummary {
        match self {
            #[cfg(target_os = "linux")]
            Self::Goa(rec) => rec.summary.clone(),
            #[cfg(target_os = "linux")]
            Self::EdsLocal(summary) => summary.clone(),
            Self::Manual(cfg) => manual_summary(cfg),
        }
    }
}

/// Account registry merging OS-native discovery and manual configuration.
#[derive(Debug, Clone)]
pub struct AccountManager {
    config: AppConfig,
}

impl AccountManager {
    /// Creates an account manager backed by `config`.
    #[must_use]
    pub fn new(config: AppConfig) -> Self {
        Self { config }
    }

    /// Returns the loaded application configuration.
    #[must_use]
    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    /// Lists all permitted accounts across OS-native brokers and manual config (secret-free).
    pub async fn list_accounts(&self) -> Result<Vec<AccountSummary>> {
        let entries = self.discover_all().await;
        Ok(entries.into_iter().map(|entry| entry.summary()).collect())
    }

    /// Resolves an account's IMAP endpoint and live auth credentials.
    pub async fn resolve_imap(&self, account_id: &str) -> Result<ImapEndpoint> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => goa::resolve_imap(&rec).await,
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "mail",
            }),
            DiscoveredAccount::Manual(cfg) => resolve_manual_imap(&cfg).await,
        }
    }

    /// Resolves an account's outbound SMTP endpoint and live auth credentials.
    pub async fn resolve_smtp(&self, account_id: &str) -> Result<SmtpEndpoint> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => goa::resolve_smtp(&rec).await,
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "smtp",
            }),
            DiscoveredAccount::Manual(cfg) => resolve_manual_smtp(&cfg).await,
        }
    }

    /// Returns the best sender email address for an account (for draft `From:` headers).
    pub async fn resolve_account_email(&self, account_id: &str) -> Result<String> {
        let account = self.find_account(account_id).await?;
        let summary = account.summary();
        summary.email.ok_or_else(|| {
            FolioError::Config(format!(
                "account '{}' does not expose an email address",
                summary.id
            ))
        })
    }

    /// Resolves an account's CalDAV HTTP endpoint and live auth credentials.
    pub async fn resolve_caldav(&self, account_id: &str) -> Result<HttpEndpoint> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => goa::resolve_caldav(&rec).await,
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "CalDAV",
            }),
            DiscoveredAccount::Manual(cfg) => resolve_manual_caldav(&cfg).await,
        }
    }

    /// Resolves an account's CardDAV HTTP endpoint and live auth credentials.
    pub async fn resolve_carddav(&self, account_id: &str) -> Result<HttpEndpoint> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => goa::resolve_carddav(&rec).await,
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "CardDAV",
            }),
            DiscoveredAccount::Manual(cfg) => resolve_manual_carddav(&cfg).await,
        }
    }

    /// Resolves an account's Tasks endpoint, returning `(endpoint, is_google_tasks_api)`.
    pub async fn resolve_tasks(&self, account_id: &str) -> Result<(HttpEndpoint, bool)> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => goa::resolve_tasks(&rec).await,
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "tasks",
            }),
            DiscoveredAccount::Manual(cfg) => Ok((resolve_manual_caldav(&cfg).await?, false)),
        }
    }

    pub(crate) async fn find_account(&self, account_id: &str) -> Result<DiscoveredAccount> {
        if account_id.trim().is_empty() {
            return Err(FolioError::AccountNotFound(account_id.to_string()));
        }
        let all = self.discover_all().await;
        select_account(all, account_id)
    }

    #[cfg_attr(
        not(target_os = "linux"),
        allow(clippy::unused_async, clippy::unused_async_trait_impl)
    )]
    async fn discover_all(&self) -> Vec<DiscoveredAccount> {
        let mut results = Vec::new();

        #[cfg(target_os = "linux")]
        let eds_catalog = if self.config.discovery.evolution_data_server {
            match crate::eds::discover_catalog().await {
                Ok(cat) => Some(cat),
                Err(err) => {
                    tracing::debug!("Evolution Data Server unavailable: {err}");
                    None
                }
            }
        } else {
            None
        };

        #[cfg(target_os = "linux")]
        if self.config.discovery.gnome_online_accounts {
            match goa::discover_accounts().await {
                Ok(goa_accounts) => {
                    for mut rec in goa_accounts {
                        if let Some(cat) = &eds_catalog {
                            if !rec.calendar_disabled
                                && !cat.calendars_for_goa(&rec.summary.id).is_empty()
                            {
                                rec.summary.capabilities.calendar = true;
                            }
                            if !rec.contacts_disabled
                                && !cat.addressbooks_for_goa(&rec.summary.id).is_empty()
                            {
                                rec.summary.capabilities.contacts = true;
                            }
                        }
                        if self
                            .config
                            .discovery
                            .is_account_allowed(&rec.summary.id, rec.summary.email.as_deref())
                        {
                            results.push(DiscoveredAccount::Goa(rec));
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!("GNOME Online Accounts unavailable: {err}");
                }
            }
        }

        #[cfg(target_os = "linux")]
        if let Some(summary) = eds_catalog
            .as_ref()
            .and_then(crate::eds::local_account_summary)
            && self
                .config
                .discovery
                .is_account_allowed(&summary.id, summary.email.as_deref())
        {
            results.push(DiscoveredAccount::EdsLocal(summary));
        }

        for manual in &self.config.accounts {
            if self
                .config
                .discovery
                .is_account_allowed(&manual.id, manual.email.as_deref())
            {
                results.push(DiscoveredAccount::Manual(manual.clone()));
            }
        }

        results
    }
}

/// Validates a CalDAV/CardDAV base URL before fetching credentials.
///
/// Rejects embedded credentials (`user:pass@host`) and requires `https://` for all remote hosts,
/// permitting plaintext `http://` only for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`).
pub(crate) fn validate_dav_base_url(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw.trim())
        .map_err(|err| FolioError::Config(format!("invalid DAV base URL: {err}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(FolioError::Config(
            "DAV base URL must not contain embedded credentials (store secrets in the OS keyring or GOA)"
                .into(),
        ));
    }
    let Some(host) = parsed.host() else {
        return Err(FolioError::Config(
            "DAV base URL must include a host".into(),
        ));
    };
    match parsed.scheme() {
        "https" => Ok(parsed.into()),
        "http" if is_loopback_host(&host) => Ok(parsed.into()),
        "http" => Err(FolioError::Config(
            "refusing to send DAV credentials over plaintext http:// to a non-loopback host (use https://)"
                .into(),
        )),
        _ => Err(FolioError::Config(
            "DAV base URL must use https:// (or http:// for loopback only)".into(),
        )),
    }
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

fn select_account(all: Vec<DiscoveredAccount>, account_id: &str) -> Result<DiscoveredAccount> {
    let query = account_id.trim();
    if query.is_empty() {
        return Err(FolioError::AccountNotFound(account_id.to_string()));
    }

    let (mut id_matches, rest): (Vec<_>, Vec<_>) = all.into_iter().partition(|entry| {
        let s = entry.summary();
        let id = s.id.trim();
        !id.is_empty() && id.eq_ignore_ascii_case(query)
    });

    if id_matches.len() == 1 {
        return Ok(id_matches.swap_remove(0));
    }
    if id_matches.len() > 1 {
        let ids: Vec<String> = id_matches.iter().map(|e| e.summary().id).collect();
        return Err(FolioError::InvalidArgument(format!(
            "ambiguous account ID '{query}' matches multiple accounts ({}); ensure account IDs are unique",
            ids.join(", ")
        )));
    }

    let mut email_matches: Vec<_> = rest
        .into_iter()
        .filter(|entry| {
            entry
                .summary()
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .is_some_and(|e| e.eq_ignore_ascii_case(query))
        })
        .collect();

    if email_matches.len() == 1 {
        return Ok(email_matches.swap_remove(0));
    }
    if email_matches.len() > 1 {
        let ids: Vec<String> = email_matches.iter().map(|e| e.summary().id).collect();
        return Err(FolioError::InvalidArgument(format!(
            "ambiguous account email '{query}' matches multiple accounts ({}); specify the exact account ID instead",
            ids.join(", ")
        )));
    }

    Err(FolioError::AccountNotFound(account_id.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DiscoveryConfig;

    fn sample_manual(id: &str, email: Option<&str>) -> ManualAccountConfig {
        ManualAccountConfig {
            id: id.to_string(),
            name: id.to_string(),
            email: email.map(ToString::to_string),
            imap_host: None,
            imap_port: 993,
            imap_username: None,
            smtp_host: None,
            smtp_port: 465,
            smtp_username: None,
            caldav_url: None,
            caldav_username: None,
            carddav_url: None,
            carddav_username: None,
        }
    }

    #[test]
    fn validate_dav_base_url_enforces_tls_and_forbids_userinfo() {
        assert!(validate_dav_base_url("https://caldav.fastmail.com/dav/").is_ok());
        assert!(validate_dav_base_url("http://localhost:8080/dav/").is_ok());
        assert!(validate_dav_base_url("http://127.0.0.1:8080/dav/").is_ok());
        assert!(validate_dav_base_url("http://[::1]:8080/dav/").is_ok());

        let http_err = validate_dav_base_url("http://dav.example.com/dav/")
            .expect_err("remote plaintext http must be rejected");
        assert!(matches!(http_err, FolioError::Config(_)));

        let userinfo_err =
            validate_dav_base_url("https://alice:top-secret-pw@dav.example.com/dav/")
                .expect_err("embedded userinfo must be rejected");
        assert!(matches!(userinfo_err, FolioError::Config(_)));
        assert!(!userinfo_err.to_string().contains("top-secret-pw"));

        let file_err = validate_dav_base_url("file:///etc/passwd")
            .expect_err("non-http scheme must be rejected");
        assert!(matches!(file_err, FolioError::Config(_)));
    }

    #[test]
    fn select_account_prefers_exact_id_and_rejects_empty_or_ambiguous_queries() {
        let entries = vec![
            DiscoveredAccount::Manual(sample_manual("account_1", Some("alice@example.com"))),
            DiscoveredAccount::Manual(sample_manual(
                "alice@example.com",
                Some("other@example.com"),
            )),
        ];
        // Exact ID match must beat an earlier account whose email matches the query.
        let picked = select_account(entries, "alice@example.com").expect("exact id wins");
        assert_eq!(picked.summary().id, "alice@example.com");

        // Shared email across two accounts must return an ambiguity error.
        let shared_email = vec![
            DiscoveredAccount::Manual(sample_manual("nextcloud", Some("alice@example.com"))),
            DiscoveredAccount::Manual(sample_manual("fastmail", Some("alice@example.com"))),
        ];
        let err = select_account(shared_email, "alice@example.com")
            .expect_err("shared email must be rejected as ambiguous");
        assert!(matches!(err, FolioError::InvalidArgument(_)));
        assert!(err.to_string().contains("nextcloud"));
        assert!(err.to_string().contains("fastmail"));

        // Duplicate account IDs must also fail as ambiguous.
        let dup_ids = vec![
            DiscoveredAccount::Manual(sample_manual("dup", Some("a@example.com"))),
            DiscoveredAccount::Manual(sample_manual("DUP", Some("b@example.com"))),
        ];
        assert!(matches!(
            select_account(dup_ids, "dup"),
            Err(FolioError::InvalidArgument(_))
        ));

        // Empty/whitespace query must never match accounts with empty id or email.
        let empty_entries = vec![DiscoveredAccount::Manual(sample_manual("", Some("")))];
        assert!(matches!(
            select_account(empty_entries, "   "),
            Err(FolioError::AccountNotFound(_))
        ));
    }

    #[tokio::test]
    async fn manual_dav_rejects_insecure_url_before_keyring_lookup() {
        let mut cal_acc = sample_manual("cal", Some("user@example.com"));
        cal_acc.caldav_url = Some("http://dav.example.com/cal/".into());
        let mut card_acc = sample_manual("card", Some("user@example.com"));
        card_acc.carddav_url = Some("https://user:s3cr3t@dav.example.com/card/".into());

        let mgr = AccountManager::new(AppConfig {
            discovery: DiscoveryConfig {
                gnome_online_accounts: false,
                ..DiscoveryConfig::default()
            },
            accounts: vec![cal_acc, card_acc],
            ..AppConfig::default()
        });

        let cal_err = mgr
            .resolve_caldav("cal")
            .await
            .expect_err("remote http caldav must fail");
        assert!(matches!(cal_err, FolioError::Config(_)));

        let card_err = mgr
            .resolve_carddav("card")
            .await
            .expect_err("embedded userinfo carddav must fail");
        assert!(matches!(card_err, FolioError::Config(_)));
        assert!(!card_err.to_string().contains("s3cr3t"));
    }
}
