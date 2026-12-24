//! User configuration (`~/.config/folio-mcp/config.toml`) and safety policy.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{FolioError, Result};
pub use crate::mcp::http::HttpConfig;

/// Maximum accepted `config.toml` file size (1 MiB) to prevent unbounded allocations.
const MAX_CONFIG_BYTES: usize = 1024 * 1024;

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
#[serde(deny_unknown_fields)]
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
    /// Optional localhost Streamable HTTP MCP transport settings (`[http]`).
    #[serde(default)]
    pub http: HttpConfig,
    /// Optional manually configured accounts (works on any OS without GOA).
    #[serde(default)]
    pub accounts: Vec<ManualAccountConfig>,
}

/// Granular opt-in write scopes (strictly disabled by default).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryConfig {
    /// Enable GNOME Online Accounts D-Bus discovery on Linux (default: `true`).
    #[serde(default = "default_true")]
    pub gnome_online_accounts: bool,
    /// Enable optional Linux Evolution Data Server (EDS) local cache adapter for
    /// instant offline Calendar & Contacts queries (default: `false`).
    #[serde(default)]
    pub evolution_data_server: bool,
    /// Enable native macOS `EventKit` (Calendar & Reminders) and `Contacts.framework`
    /// discovery on macOS (default: `true`).
    #[serde(default = "default_true")]
    pub macos_native: bool,
    /// Enable optional read-only macOS Mail.app `Envelope Index` + `.emlx` reader
    /// (default: `false`; requires Full Disk Access on macOS).
    #[serde(default)]
    pub macos_mail_app: bool,
    /// Enable optional read-only Windows Classic Outlook COM (`Outlook.Application`) adapter
    /// (default: `false`; requires Classic Outlook on Windows).
    #[serde(default)]
    pub windows_outlook: bool,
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
            evolution_data_server: false,
            macos_native: true,
            macos_mail_app: false,
            windows_outlook: false,
            allow_accounts: Vec::new(),
            deny_accounts: Vec::new(),
        }
    }
}

impl DiscoveryConfig {
    /// Returns `true` if an account with the given `id` and optional `email` is permitted.
    #[must_use]
    pub fn is_account_allowed(&self, id: &str, email: Option<&str>) -> bool {
        let id = id.trim();
        let email = email.map(str::trim).filter(|e| !e.is_empty());
        let matches = |list: &[String]| {
            list.iter().any(|raw| {
                let entry = raw.trim();
                !entry.is_empty()
                    && ((!id.is_empty() && entry.eq_ignore_ascii_case(id))
                        || email.is_some_and(|e| entry.eq_ignore_ascii_case(e)))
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
#[serde(deny_unknown_fields)]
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
/// user config path (returning defaults only when the default file genuinely does not exist).
pub fn load_config(path: Option<&Path>) -> Result<AppConfig> {
    if let Some(p) = path {
        load_config_from(p, true)
    } else {
        let Some(default_path) = default_config_path() else {
            return Ok(AppConfig::default());
        };
        load_config_from(&default_path, false)
    }
}

fn load_config_from(file_path: &Path, is_explicit: bool) -> Result<AppConfig> {
    match std::fs::metadata(file_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(FolioError::Config(format!(
                    "config path is not a regular file: {}",
                    file_path.display()
                )));
            }
            if meta.len() > MAX_CONFIG_BYTES as u64 {
                return Err(FolioError::Config(format!(
                    "config file {} exceeds maximum size of {MAX_CONFIG_BYTES} bytes",
                    file_path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::symlink_metadata(file_path) {
                Ok(_) => {
                    return Err(FolioError::Config(format!(
                        "config file is a broken symlink: {}",
                        file_path.display()
                    )));
                }
                Err(sym_err) if sym_err.kind() == std::io::ErrorKind::NotFound => {
                    if is_explicit {
                        return Err(FolioError::Config(format!(
                            "config file not found: {}",
                            file_path.display()
                        )));
                    }
                    return Ok(AppConfig::default());
                }
                Err(sym_err) => {
                    return Err(FolioError::Config(format!(
                        "failed to inspect {}: {sym_err}",
                        file_path.display()
                    )));
                }
            }
        }
        Err(err) => {
            return Err(FolioError::Config(format!(
                "failed to access {}: {err}",
                file_path.display()
            )));
        }
    }

    let file = std::fs::File::open(file_path).map_err(|err| {
        FolioError::Config(format!("failed to open {}: {err}", file_path.display()))
    })?;
    let open_meta = file.metadata().map_err(|err| {
        FolioError::Config(format!("failed to inspect {}: {err}", file_path.display()))
    })?;
    if !open_meta.is_file() {
        return Err(FolioError::Config(format!(
            "config path is not a regular file: {}",
            file_path.display()
        )));
    }

    let mut buf = Vec::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|err| {
            FolioError::Config(format!("failed to read {}: {err}", file_path.display()))
        })?;
    if buf.len() > MAX_CONFIG_BYTES {
        return Err(FolioError::Config(format!(
            "config file {} exceeds maximum size of {MAX_CONFIG_BYTES} bytes",
            file_path.display()
        )));
    }
    let raw = String::from_utf8(buf).map_err(|err| {
        FolioError::Config(format!(
            "config file {} is not valid UTF-8: {err}",
            file_path.display()
        ))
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
            evolution_data_server: false,
            allow_accounts: vec!["personal@example.com".to_string(), "fastmail".to_string()],
            deny_accounts: vec!["blocked@example.com".to_string()],
            ..DiscoveryConfig::default()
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

    #[test]
    fn default_missing_config_returns_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does-not-exist.toml");
        let cfg = load_config_from(&missing, false).expect("absent default config returns default");
        assert!(cfg.discovery.gnome_online_accounts);
        assert!(cfg.accounts.is_empty());
    }

    #[test]
    fn rejects_unknown_fields_in_all_config_sections() {
        let cases = [
            "[discover]\ngnome_online_accounts = false\n",
            "[discovery]\ndeny_account = [\"work@corp.com\"]\n",
            "[writes]\nallow_send = true\n",
            "[safety]\nmax_result = 10\n",
            "[[accounts]]\nid = \"a\"\nname = \"A\"\nimap_server = \"imap.example.com\"\n",
        ];
        for raw in cases {
            assert!(
                toml::from_str::<AppConfig>(raw).is_err(),
                "expected unknown field error for:\n{raw}"
            );
        }
    }

    #[test]
    fn allow_and_deny_filters_trim_whitespace_and_skip_empty_entries() {
        let cfg = DiscoveryConfig {
            gnome_online_accounts: true,
            evolution_data_server: false,
            allow_accounts: vec!["  personal@example.com  ".into(), "   ".into()],
            deny_accounts: vec!["  work@corp.com  ".into(), String::new()],
            ..DiscoveryConfig::default()
        };
        assert!(cfg.is_account_allowed("goa_1", Some(" PERSONAL@EXAMPLE.COM ")));
        assert!(!cfg.is_account_allowed("goa_2", Some("work@corp.com")));
        assert!(!cfg.is_account_allowed("", None));

        // Whitespace-only allow_accounts list fails closed rather than opening all accounts.
        let empty_allow = DiscoveryConfig {
            gnome_online_accounts: true,
            evolution_data_server: false,
            allow_accounts: vec!["   ".into()],
            deny_accounts: Vec::new(),
            ..DiscoveryConfig::default()
        };
        assert!(!empty_allow.is_account_allowed("goa_1", Some("user@example.com")));
    }

    #[test]
    fn load_config_rejects_directory_and_oversized_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir_err = load_config_from(dir.path(), false).expect_err("directory must be rejected");
        assert!(matches!(dir_err, FolioError::Config(_)));

        let huge_path = dir.path().join("huge.toml");
        let oversized = vec![b'#'; MAX_CONFIG_BYTES + 16];
        std::fs::write(&huge_path, oversized).expect("write oversized file");
        let size_err =
            load_config_from(&huge_path, false).expect_err("oversized config must be rejected");
        assert!(matches!(size_err, FolioError::Config(_)));
    }

    #[cfg(unix)]
    #[test]
    fn default_config_fails_closed_on_broken_symlink_and_unreadable_file() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().expect("tempdir");
        let broken = dir.path().join("broken.toml");
        symlink(dir.path().join("nonexistent-target.toml"), &broken).expect("symlink");
        let sym_err =
            load_config_from(&broken, false).expect_err("broken symlink must fail closed");
        assert!(matches!(sym_err, FolioError::Config(_)));

        let locked_dir = dir.path().join("locked");
        std::fs::create_dir(&locked_dir).expect("mkdir");
        let restricted = locked_dir.join("config.toml");
        std::fs::write(&restricted, "[discovery]\ngnome_online_accounts = false\n")
            .expect("write config");
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");

        let res = load_config_from(&restricted, false);
        // Restore permissions before asserting so TempDir cleanup always succeeds.
        let _ = std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o700));
        // Non-root receives PermissionDenied (must fail closed); root reads the real file
        // (must never silently fall back to AppConfig::default() where GOA is true).
        match res {
            Err(err) => assert!(matches!(err, FolioError::Config(_))),
            Ok(cfg) => assert!(
                !cfg.discovery.gnome_online_accounts,
                "must never fall back to AppConfig::default() on unreadable config"
            ),
        }
    }
}
