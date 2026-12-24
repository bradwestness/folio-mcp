//! Backend readiness diagnostics for `folio-mcp doctor`.

use crate::accounts::AccountManager;
use crate::model::AccountSummary;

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

impl AccountManager {
    /// Runs backend readiness checks without printing or fetching any secrets.
    pub async fn doctor(&self) -> DoctorReport {
        let mut checks = Vec::new();
        let disc = &self.config().discovery;

        #[cfg(target_os = "linux")]
        collect_linux_checks(disc, &mut checks).await;

        #[cfg(target_os = "macos")]
        collect_macos_checks(disc, &mut checks);

        #[cfg(target_os = "windows")]
        collect_windows_checks(disc, &mut checks);

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        checks.push((
            "OS Account Auto-Discovery".into(),
            "Manual config + OS keyring active".into(),
        ));

        #[cfg(not(target_os = "linux"))]
        if disc.evolution_data_server {
            checks.push((
                "Evolution Data Server (D-Bus)".into(),
                "Linux only (ignored on this OS)".into(),
            ));
        }

        #[cfg(not(target_os = "macos"))]
        if disc.macos_mail_app {
            checks.push((
                "macOS Mail.app (Envelope Index)".into(),
                "macOS only (ignored on this OS)".into(),
            ));
        }

        #[cfg(not(target_os = "windows"))]
        if disc.windows_outlook {
            checks.push((
                "Windows Classic Outlook (COM)".into(),
                "Windows only (ignored on this OS)".into(),
            ));
        }

        checks.push((
            "Manual Config Accounts".into(),
            format!("{} configured", self.config().accounts.len()),
        ));

        let accounts = self.list_accounts().await.unwrap_or_default();
        DoctorReport {
            os: std::env::consts::OS,
            checks,
            accounts,
        }
    }
}

#[cfg(target_os = "linux")]
async fn collect_linux_checks(
    disc: &crate::config::DiscoveryConfig,
    checks: &mut Vec<(String, String)>,
) {
    if disc.gnome_online_accounts {
        match crate::accounts::goa::discover_accounts().await {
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

    if disc.evolution_data_server {
        match crate::eds::discover_catalog().await {
            Ok(catalog) => checks.push((
                "Evolution Data Server (D-Bus)".into(),
                format!(
                    "OK ({} calendar(s), {} address book(s) cached)",
                    catalog.calendars.len(),
                    catalog.addressbooks.len()
                ),
            )),
            Err(err) => checks.push((
                "Evolution Data Server (D-Bus)".into(),
                format!("Unavailable ({err})"),
            )),
        }
    } else {
        checks.push((
            "Evolution Data Server (D-Bus)".into(),
            "Disabled (enable via --eds or [discovery] evolution_data_server = true)".into(),
        ));
    }

    if disc.kde_accounts {
        let kde_list = crate::kde::discover_accounts();
        let wallet_status = crate::kde::kwallet::probe_kwallet_status().await;
        let summary = if kde_list.is_empty() {
            format!(
                "Not configured (0 account(s); KWallet: {})",
                wallet_status.doctor_label()
            )
        } else {
            format!(
                "OK ({} account(s) found; KWallet: {})",
                kde_list.len(),
                wallet_status.doctor_label()
            )
        };
        checks.push(("KDE KAccounts & Akonadi".into(), summary));
    } else {
        checks.push((
            "KDE KAccounts & Akonadi".into(),
            "Disabled in config".into(),
        ));
    }
}

#[cfg(target_os = "macos")]
fn collect_macos_checks(disc: &crate::config::DiscoveryConfig, checks: &mut Vec<(String, String)>) {
    if disc.macos_native {
        let status = crate::macos::probe_native_status();
        checks.push((
            "macOS Calendar (EventKit)".into(),
            status.calendar.doctor_label().into(),
        ));
        checks.push((
            "macOS Reminders (EventKit)".into(),
            status.reminders.doctor_label().into(),
        ));
        checks.push((
            "macOS Contacts (Contacts.framework)".into(),
            status.contacts.doctor_label().into(),
        ));
    } else {
        checks.push((
            "macOS Native (EventKit + Contacts)".into(),
            "Disabled in config".into(),
        ));
    }

    if disc.macos_mail_app {
        match crate::macos::mail_app::MailAppStore::discover_default() {
            Ok(store) => checks.push((
                "macOS Mail.app (Envelope Index)".into(),
                format!("OK ({})", store.index_path().display()),
            )),
            Err(err) => checks.push((
                "macOS Mail.app (Envelope Index)".into(),
                format!("Unavailable ({err})"),
            )),
        }
    } else {
        checks.push((
            "macOS Mail.app (Envelope Index)".into(),
            "Disabled (enable via --macos-mail-app or [discovery] macos_mail_app = true)".into(),
        ));
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_checks(
    disc: &crate::config::DiscoveryConfig,
    checks: &mut Vec<(String, String)>,
) {
    checks.push((
        "Windows Credential Manager".into(),
        "Active (keyring backend for manual accounts)".into(),
    ));
    if disc.windows_outlook {
        let status = crate::windows::probe_outlook_status();
        checks.push((
            "Windows Classic Outlook (COM)".into(),
            status.doctor_label(),
        ));
    } else {
        checks.push((
            "Windows Classic Outlook (COM)".into(),
            "Disabled (enable via --windows-outlook or [discovery] windows_outlook = true)".into(),
        ));
    }
}
