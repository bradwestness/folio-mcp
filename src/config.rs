//! User configuration (`~/.config/folio-mcp/config.toml`) and safety policy.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{FolioError, Result};

/// Default maximum number of items returned by list/search tools.
pub const DEFAULT_MAX_RESULTS: usize = 25;
/// Hard ceiling on result counts to prevent runaway context dumps.
pub const HARD_MAX_RESULTS: usize = 100;
/// Default maximum character count for sanitized message/event bodies.
pub const DEFAULT_MAX_BODY_CHARS: usize = 16_000;
/// Hard ceiling on returned body character count.
pub const HARD_MAX_BODY_CHARS: usize = 64_000;

/// Top-level configuration loaded from `~/.config/folio-mcp/config.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppConfig {
    /// Global safety & output limits.
    #[serde(default)]
    pub safety: SafetyConfig,
    /// Opt-in write permissions (all disabled by default).
    #[serde(default)]
    pub writes: WritesConfig,
    /// Discovery toggles and account filters.
    #[serde(default)]
    pub discovery: DiscoveryConfig,
    /// Optional manually configured accounts (works on any OS without GOA).
    #[serde(default)]
    pub accounts: Vec<ManualAccountConfig>,
}

/// Granular opt-in write scopes (strictly disabled by default).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritesConfig {
    /// Allow creating IMAP drafts (`create_draft`).
    #[serde(default)]
    pub drafts: bool,
    /// Allow reversible mail triage (`triage_message`).
    #[serde(default)]
    pub triage: bool,
    /// Allow creating/deleting calendar events (`create_event`, `delete_event`).
    #[serde(default)]
    pub calendar: bool,
    /// Allow creating/completing tasks (`create_task`, `complete_task`).
    #[serde(default)]
    pub tasks: bool,
    /// Allow creating contacts (`create_contact`).
    #[serde(default)]
    pub contacts: bool,
    /// Allow sending outbound email via SMTP (`send_email`).
    #[serde(default)]
    pub send: bool,
}

impl WritesConfig {
    /// Enables all low-blast-radius/reversible write scopes (`drafts`, `triage`, `calendar`,
    /// `tasks`, `contacts`) while keeping outbound `send` disabled.
    pub fn enable_safe_writes(&mut self) {
        self.drafts = true;
        self.triage = true;
        self.calendar = true;
        self.tasks = true;
        self.contacts = true;
    }

    /// Returns `true` if any write capability is enabled.
    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.drafts || self.triage || self.calendar || self.tasks || self.contacts || self.send
    }
}

/// Safety and truncation limits applied to all MCP responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyConfig {
    /// Default limit for search/list tools.
    #[serde(default = "default_max_results")]
    pub max_results: usize,
    /// Maximum characters retained in message/event/note bodies.
    #[serde(default = "default_max_body_chars")]
    pub max_body_chars: usize,
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            max_results: DEFAULT_MAX_RESULTS,
            max_body_chars: DEFAULT_MAX_BODY_CHARS,
        }
    }
}

impl SafetyConfig {
    /// Clamps a caller-provided limit against configured and hard bounds.
    #[must_use]
    pub fn clamp_limit(&self, requested: Option<usize>) -> usize {
        let configured = self.max_results.clamp(1, HARD_MAX_RESULTS);
        requested.unwrap_or(configured).clamp(1, HARD_MAX_RESULTS)
    }

    /// Returns the effective bounded body character limit.
    #[must_use]
    pub fn effective_max_body_chars(&self) -> usize {
        self.max_body_chars.clamp(256, HARD_MAX_BODY_CHARS)
    }
}

/// Controls which OS-native discovery backends and account IDs are exposed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    /// Enable GNOME Online Accounts D-Bus discovery on Linux (default: `true`).
    #[serde(default = "default_true")]
    pub gnome_online_accounts: bool,
    /// If non-empty, only expose accounts whose ID or email matches one of these entries.
    #[serde(default)]
    pub allow_accounts: Vec<String>,
    /// Accounts whose ID or email matches any entry here are hidden.
    #[serde(default)]
    pub deny_accounts: Vec<String>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            gnome_online_accounts: true,
            allow_accounts: Vec::new(),
            deny_accounts: Vec::new(),
        }
    }
}

impl DiscoveryConfig {
    /// Returns `true` if an account with the given `id` and optional `email` is permitted.
    #[must_use]
    pub fn is_account_allowed(&self, id: &str, email: Option<&str>) -> bool {
        let matches = |list: &[String]| {
            list.iter().any(|entry| {
                entry.eq_ignore_ascii_case(id)
                    || email.is_some_and(|e| entry.eq_ignore_ascii_case(e))
            })
        };

        if matches(&self.deny_accounts) {
            return false;
        }
        if !self.allow_accounts.is_empty() && !matches(&self.allow_accounts) {
            return false;
        }
        true
    }
}

/// Manually configured IMAP / CalDAV / CardDAV account backed by the OS keyring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManualAccountConfig {
    /// Unique account identifier (e.g. `fastmail`, `work`).
    pub id: String,
    /// Human-readable display label.
    pub name: String,
    /// Primary email address.
    pub email: Option<String>,
    /// IMAP server host (e.g. `imap.fastmail.com`).
    pub imap_host: Option<String>,
    /// IMAP server port (defaults to `993`).
    #[serde(default = "default_imap_port")]
    pub imap_port: u16,
    /// IMAP username (defaults to `email`).
    pub imap_username: Option<String>,
    /// Optional SMTP server host (e.g. `smtp.fastmail.com`) for `--allow-send`.
    pub smtp_host: Option<String>,
    /// SMTP server port (defaults to `465` implicit TLS).
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    /// Optional SMTP username (defaults to `imap_username` / `email`).
    pub smtp_username: Option<String>,
    /// Optional CalDAV base URL.
    pub caldav_url: Option<String>,
    /// Optional CalDAV username (defaults to `imap_username` / `email`).
    pub caldav_username: Option<String>,
    /// Optional CardDAV base URL.
    pub carddav_url: Option<String>,
    /// Optional CardDAV username (defaults to `caldav_username` / `imap_username` / `email`).
    pub carddav_username: Option<String>,
}

/// Returns the default configuration file path (`~/.config/folio-mcp/config.toml`).
#[must_use]
pub fn default_config_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("folio-mcp").join("config.toml"))
}

/// Loads configuration from an explicit `path` (failing closed if missing) or the default
/// user config path (returning defaults when the default file is absent).
pub fn load_config(path: Option<&Path>) -> Result<AppConfig> {
    let file_path = if let Some(p) = path {
        if !p.exists() {
            return Err(FolioError::Config(format!(
                "config file not found: {}",
                p.display()
            )));
        }
        p.to_path_buf()
    } else {
        let Some(default_path) = default_config_path() else {
            return Ok(AppConfig::default());
        };
        if !default_path.exists() {
            return Ok(AppConfig::default());
        }
        default_path
    };

    let raw = std::fs::read_to_string(&file_path).map_err(|err| {
        FolioError::Config(format!("failed to read {}: {err}", file_path.display()))
    })?;

    toml::from_str::<AppConfig>(&raw).map_err(|err| {
        FolioError::Config(format!("invalid TOML in {}: {err}", file_path.display()))
    })
}

const fn default_max_results() -> usize {
    DEFAULT_MAX_RESULTS
}

const fn default_max_body_chars() -> usize {
    DEFAULT_MAX_BODY_CHARS
}

const fn default_true() -> bool {
    true
}

const fn default_imap_port() -> u16 {
    993
}

const fn default_smtp_port() -> u16 {
    465
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_and_deny_filters_match_id_or_email_case_insensitively() {
        let cfg = DiscoveryConfig {
            gnome_online_accounts: true,
            allow_accounts: vec!["personal@example.com".to_string(), "fastmail".to_string()],
            deny_accounts: vec!["blocked@example.com".to_string()],
        };

        assert!(cfg.is_account_allowed("goa_1", Some("PERSONAL@EXAMPLE.COM")));
        assert!(cfg.is_account_allowed("fastmail", None));
        assert!(!cfg.is_account_allowed("goa_2", Some("other@example.com")));
        assert!(!cfg.is_account_allowed("goa_3", Some("blocked@example.com")));
    }

    #[test]
    fn parses_manual_toml_config() {
        let toml_str = r#"
            [safety]
            max_results = 40
            max_body_chars = 8000

            [[accounts]]
            id = "fastmail"
            name = "Fastmail"
            email = "user@fastmail.com"
            imap_host = "imap.fastmail.com"
            caldav_url = "https://caldav.fastmail.com/dav/"
        "#;
        let parsed: AppConfig = toml::from_str(toml_str).expect("valid config");
        assert_eq!(parsed.safety.max_results, 40);
        assert_eq!(parsed.accounts.len(), 1);
        assert_eq!(parsed.accounts[0].imap_port, 993);
    }

    #[test]
    fn explicit_missing_config_path_fails_closed() {
        let missing = std::env::temp_dir().join(format!(
            "folio-mcp-missing-config-{}.toml",
            std::process::id()
        ));
        let err = load_config(Some(&missing)).expect_err("missing explicit --config must error");
        assert!(matches!(err, FolioError::Config(_)));
    }
}
