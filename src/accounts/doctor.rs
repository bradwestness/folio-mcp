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

        #[cfg(target_os = "linux")]
        if self.config().discovery.gnome_online_accounts {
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

        #[cfg(target_os = "linux")]
        if self.config().discovery.evolution_data_server {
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

        #[cfg(not(target_os = "linux"))]
        {
            checks.push((
                "OS Account Auto-Discovery".into(),
                "Manual config + OS keyring active (native macOS/Windows adapters planned)".into(),
            ));
            if self.config().discovery.evolution_data_server {
                checks.push((
                    "Evolution Data Server (D-Bus)".into(),
                    "Linux only (ignored on this OS)".into(),
                ));
            }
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
