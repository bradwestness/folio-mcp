//! Unified cross-platform account discovery and credential resolution.
//!
//! Merges OS-native account brokers (GNOME Online Accounts on Linux; future EventKit/Contacts
//! on macOS and Outlook/Credential Manager on Windows) with manually configured accounts.

#[cfg(target_os = "linux")]
pub mod goa;

use crate::config::{AppConfig, ManualAccountConfig};
use crate::error::{FolioError, Result};
use crate::keyring_store;
use crate::model::{
    AccountCapabilities, AccountSource, AccountSummary, AuthMethod, HttpEndpoint, ImapEndpoint,
};

/// Diagnostic status reported by `folio-mcp doctor`.
#[derive(Debug, Clone)]
pub struct DoctorReport {
    /// Operating system target name.
    pub os: &'static str,
    /// Status lines for each backend.
    pub checks: Vec<(String, String)>,
    /// Total discovered accounts.
    pub accounts: Vec<AccountSummary>,
}

/// Discovered internal account entry linking public metadata to its backend resolver.
#[derive(Debug, Clone)]
enum DiscoveredAccount {
    #[cfg(target_os = "linux")]
    Goa(goa::GoaAccountRecord),
    Manual(ManualAccountConfig),
}

impl DiscoveredAccount {
    fn summary(&self) -> AccountSummary {
        match self {
            #[cfg(target_os = "linux")]
            Self::Goa(rec) => rec.summary.clone(),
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

    /// Runs backend readiness checks without printing or fetching any secrets.
    pub async fn doctor(&self) -> DoctorReport {
        let mut checks = Vec::new();

        #[cfg(target_os = "linux")]
        if self.config.discovery.gnome_online_accounts {
            match goa::discover_accounts().await {
                Ok(list) => checks.push((
                    "GNOME Online Accounts (D-Bus)".into(),
                    format!("OK ({} account(s) found)", list.len()),
                )),
                Err(err) => checks.push((
                    "GNOME Online Accounts (D-Bus)".into(),
                    format!("Unavailable ({err})"),
                )),
            }
        } else {
            checks.push((
                "GNOME Online Accounts (D-Bus)".into(),
                "Disabled in config".into(),
            ));
        }

        #[cfg(not(target_os = "linux"))]
        checks.push((
            "OS Account Auto-Discovery".into(),
            "Manual config + OS keyring active (native macOS/Windows adapters planned)".into(),
        ));

        checks.push((
            "Manual Config Accounts".into(),
            format!("{} configured", self.config.accounts.len()),
        ));

        let accounts = self.list_accounts().await.unwrap_or_default();
        DoctorReport {
            os: std::env::consts::OS,
            checks,
            accounts,
        }
    }

    /// Resolves an account's IMAP endpoint and live auth credentials.
    pub async fn resolve_imap(&self, account_id: &str) -> Result<ImapEndpoint> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => goa::resolve_imap(&rec).await,
            DiscoveredAccount::Manual(cfg) => resolve_manual_imap(&cfg),
        }
    }

    /// Resolves an account's CalDAV HTTP endpoint and live auth credentials.
    pub async fn resolve_caldav(&self, account_id: &str) -> Result<HttpEndpoint> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => goa::resolve_caldav(&rec).await,
            DiscoveredAccount::Manual(cfg) => resolve_manual_caldav(&cfg),
        }
    }

    /// Resolves an account's CardDAV HTTP endpoint and live auth credentials.
    pub async fn resolve_carddav(&self, account_id: &str) -> Result<HttpEndpoint> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => goa::resolve_carddav(&rec).await,
            DiscoveredAccount::Manual(cfg) => resolve_manual_carddav(&cfg),
        }
    }

    /// Resolves an account's Tasks endpoint, returning `(endpoint, is_google_tasks_api)`.
    pub async fn resolve_tasks(&self, account_id: &str) -> Result<(HttpEndpoint, bool)> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => goa::resolve_tasks(&rec).await,
            DiscoveredAccount::Manual(cfg) => Ok((resolve_manual_caldav(&cfg)?, false)),
        }
    }

    async fn find_account(&self, account_id: &str) -> Result<DiscoveredAccount> {
        let query = account_id.trim();
        let all = self.discover_all().await;
        all.into_iter()
            .find(|entry| {
                let s = entry.summary();
                s.id.eq_ignore_ascii_case(query)
                    || s.email
                        .as_deref()
                        .is_some_and(|e| e.eq_ignore_ascii_case(query))
            })
            .ok_or_else(|| FolioError::AccountNotFound(account_id.to_string()))
    }

    #[cfg_attr(
        not(target_os = "linux"),
        allow(clippy::unused_async, clippy::unused_async_trait_impl)
    )]
    async fn discover_all(&self) -> Vec<DiscoveredAccount> {
        let mut results = Vec::new();

        #[cfg(target_os = "linux")]
        if self.config.discovery.gnome_online_accounts {
            match goa::discover_accounts().await {
                Ok(goa_accounts) => {
                    for rec in goa_accounts {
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

fn manual_summary(cfg: &ManualAccountConfig) -> AccountSummary {
    AccountSummary {
        id: cfg.id.clone(),
        name: cfg.name.clone(),
        provider: "manual".to_string(),
        email: cfg.email.clone(),
        source: AccountSource::ManualConfig,
        attention_needed: false,
        capabilities: AccountCapabilities {
            mail: cfg.imap_host.is_some(),
            calendar: cfg.caldav_url.is_some(),
            contacts: cfg.carddav_url.is_some(),
            tasks: cfg.caldav_url.is_some(),
        },
    }
}

fn resolve_manual_imap(cfg: &ManualAccountConfig) -> Result<ImapEndpoint> {
    let host = cfg
        .imap_host
        .clone()
        .ok_or_else(|| FolioError::UnsupportedCapability {
            account: cfg.id.clone(),
            capability: "mail",
        })?;
    let username = cfg
        .imap_username
        .clone()
        .or_else(|| cfg.email.clone())
        .ok_or_else(|| {
            FolioError::Config(format!(
                "manual account '{}' needs `imap_username` or `email`",
                cfg.id
            ))
        })?;
    let password = keyring_store::get_secret(&cfg.id, "imap")?;
    Ok(ImapEndpoint {
        host,
        port: cfg.imap_port,
        use_tls: cfg.imap_port != 143,
        auth: AuthMethod::Password { username, password },
    })
}

fn resolve_manual_caldav(cfg: &ManualAccountConfig) -> Result<HttpEndpoint> {
    let base_url = cfg
        .caldav_url
        .clone()
        .ok_or_else(|| FolioError::UnsupportedCapability {
            account: cfg.id.clone(),
            capability: "calendar",
        })?;
    let username = cfg
        .caldav_username
        .clone()
        .or_else(|| cfg.imap_username.clone())
        .or_else(|| cfg.email.clone())
        .ok_or_else(|| {
            FolioError::Config(format!(
                "manual account '{}' needs `caldav_username` or `email`",
                cfg.id
            ))
        })?;
    let password = keyring_store::get_secret(&cfg.id, "caldav")
        .or_else(|_| keyring_store::get_secret(&cfg.id, "imap"))?;
    Ok(HttpEndpoint {
        base_url,
        auth: AuthMethod::Password { username, password },
    })
}

fn resolve_manual_carddav(cfg: &ManualAccountConfig) -> Result<HttpEndpoint> {
    let base_url = cfg
        .carddav_url
        .clone()
        .ok_or_else(|| FolioError::UnsupportedCapability {
            account: cfg.id.clone(),
            capability: "contacts",
        })?;
    let username = cfg
        .carddav_username
        .clone()
        .or_else(|| cfg.caldav_username.clone())
        .or_else(|| cfg.imap_username.clone())
        .or_else(|| cfg.email.clone())
        .ok_or_else(|| {
            FolioError::Config(format!(
                "manual account '{}' needs `carddav_username` or `email`",
                cfg.id
            ))
        })?;
    let password = keyring_store::get_secret(&cfg.id, "carddav")
        .or_else(|_| keyring_store::get_secret(&cfg.id, "caldav"))
        .or_else(|_| keyring_store::get_secret(&cfg.id, "imap"))?;
    Ok(HttpEndpoint {
        base_url,
        auth: AuthMethod::Password { username, password },
    })
}
