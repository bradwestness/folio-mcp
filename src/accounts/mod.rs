//! Unified cross-platform account discovery and credential resolution.
//!
//! Merges OS-native account brokers (GNOME Online Accounts, EDS, and KDE KAccounts/Akonadi
//! on Linux, EventKit, Contacts, and Mail.app on macOS, and optional Classic Outlook COM
//! on Windows) with manually configured accounts.

mod dispatch;
mod dispatch_mail_tasks;
mod doctor;
#[cfg(target_os = "linux")]
pub mod goa;
#[cfg(target_os = "linux")]
mod goa_parse;
mod manual;
mod select;

pub use crate::accounts::doctor::DoctorReport;
use crate::accounts::manual::{
    manual_summary, resolve_manual_caldav, resolve_manual_carddav, resolve_manual_imap,
    resolve_manual_smtp,
};
pub(crate) use crate::accounts::select::{select_account, validate_dav_base_url};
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
    #[cfg(target_os = "linux")]
    Kde(Box<crate::kde::KdeAccountRecord>),
    #[cfg(target_os = "macos")]
    MacosNative(AccountSummary),
    #[cfg(target_os = "macos")]
    MacosMailApp(AccountSummary),
    #[cfg(target_os = "windows")]
    WindowsOutlook(AccountSummary),
    Manual(ManualAccountConfig),
}

impl DiscoveredAccount {
    pub(crate) fn summary(&self) -> AccountSummary {
        match self {
            #[cfg(target_os = "linux")]
            Self::Goa(rec) => rec.summary.clone(),
            #[cfg(target_os = "linux")]
            Self::EdsLocal(summary) => summary.clone(),
            #[cfg(target_os = "linux")]
            Self::Kde(rec) => rec.summary.clone(),
            #[cfg(target_os = "macos")]
            Self::MacosNative(summary) | Self::MacosMailApp(summary) => summary.clone(),
            #[cfg(target_os = "windows")]
            Self::WindowsOutlook(summary) => summary.clone(),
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
            DiscoveredAccount::Kde(rec) => crate::kde::resolve_imap(&rec).await,
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "mail",
            }),
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) | DiscoveredAccount::MacosMailApp(summary) => {
                Err(FolioError::UnsupportedCapability {
                    account: summary.id,
                    capability: "IMAP",
                })
            }
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "IMAP",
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
            DiscoveredAccount::Kde(rec) => crate::kde::resolve_smtp(&rec).await,
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "smtp",
            }),
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) | DiscoveredAccount::MacosMailApp(summary) => {
                Err(FolioError::UnsupportedCapability {
                    account: summary.id,
                    capability: "smtp",
                })
            }
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(summary) => Err(FolioError::UnsupportedCapability {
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
            DiscoveredAccount::Kde(rec) => crate::kde::resolve_caldav(&rec).await,
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "CalDAV",
            }),
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) | DiscoveredAccount::MacosMailApp(summary) => {
                Err(FolioError::UnsupportedCapability {
                    account: summary.id,
                    capability: "CalDAV",
                })
            }
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(summary) => Err(FolioError::UnsupportedCapability {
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
            DiscoveredAccount::Kde(rec) => crate::kde::resolve_carddav(&rec).await,
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "CardDAV",
            }),
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) | DiscoveredAccount::MacosMailApp(summary) => {
                Err(FolioError::UnsupportedCapability {
                    account: summary.id,
                    capability: "CardDAV",
                })
            }
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(summary) => Err(FolioError::UnsupportedCapability {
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
            DiscoveredAccount::Kde(rec) => crate::kde::resolve_tasks(&rec).await,
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "tasks",
            }),
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) | DiscoveredAccount::MacosMailApp(summary) => {
                Err(FolioError::UnsupportedCapability {
                    account: summary.id,
                    capability: "tasks writes",
                })
            }
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "tasks writes",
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
        self.discover_linux_accounts(&mut results).await;
        #[cfg(target_os = "macos")]
        self.discover_macos_accounts(&mut results);
        #[cfg(target_os = "windows")]
        self.discover_windows_accounts(&mut results);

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

    #[cfg(target_os = "linux")]
    async fn discover_linux_accounts(&self, results: &mut Vec<DiscoveredAccount>) {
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

        if self.config.discovery.kde_accounts {
            for rec in crate::kde::discover_accounts() {
                if self
                    .config
                    .discovery
                    .is_account_allowed(&rec.summary.id, rec.summary.email.as_deref())
                {
                    results.push(DiscoveredAccount::Kde(Box::new(rec)));
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn discover_macos_accounts(&self, results: &mut Vec<DiscoveredAccount>) {
        if self.config.discovery.macos_native {
            let status = crate::macos::probe_native_status();
            if let Some(summary) = crate::macos::native_account_summary(&status)
                && self
                    .config
                    .discovery
                    .is_account_allowed(&summary.id, summary.email.as_deref())
            {
                results.push(DiscoveredAccount::MacosNative(summary));
            }
        }
        if self.config.discovery.macos_mail_app
            && crate::macos::mail_app::MailAppStore::discover_default().is_ok()
        {
            let summary = crate::macos::mail_app_account_summary();
            if self
                .config
                .discovery
                .is_account_allowed(&summary.id, summary.email.as_deref())
            {
                results.push(DiscoveredAccount::MacosMailApp(summary));
            }
        }
    }

    #[cfg(target_os = "windows")]
    fn discover_windows_accounts(&self, results: &mut Vec<DiscoveredAccount>) {
        if self.config.discovery.windows_outlook
            && crate::windows::probe_outlook_status().is_available()
        {
            let summary = crate::windows::outlook_account_summary();
            if self
                .config
                .discovery
                .is_account_allowed(&summary.id, summary.email.as_deref())
            {
                results.push(DiscoveredAccount::WindowsOutlook(summary));
            }
        }
    }
}
