//! macOS native PIM backends: `EventKit` (Calendar & Reminders), `Contacts.framework`,
//! and optional read-only Mail.app (`Envelope Index` SQLite + `.emlx` reader).
//!
//! Pure normalization, filtering, `.emlx` parsing, and read-only SQLite `Envelope Index`
//! queries compile and are verified on Linux, macOS, and Windows; only the thin `objc2`
//! framework adapters (`eventkit`, `contacts`) are macOS-only.

#[cfg(target_os = "macos")]
pub mod contacts;
pub mod emlx;
#[cfg(target_os = "macos")]
pub mod eventkit;
#[cfg(target_os = "macos")]
mod eventkit_extract;
pub mod mail_app;
mod mail_app_sql;
pub mod normalize;
mod normalize_contacts;
mod normalize_eventkit;

use crate::model::{AccountCapabilities, AccountSource, AccountSummary};

/// Account ID exposed for native macOS `EventKit` (Calendar + Reminders) & `Contacts.framework`.
pub const MACOS_NATIVE_ACCOUNT_ID: &str = "macos_native";

/// Account ID exposed for the optional read-only macOS Mail.app `Envelope Index` backend.
pub const MACOS_MAIL_APP_ACCOUNT_ID: &str = "macos_mail_app";

/// Prefix used on `CalendarSummary.id` and `TaskListSummary.id` values served by `EventKit`.
pub const EK_ID_PREFIX: &str = "ek:";

/// Maximum length in bytes of a sanitized `EventKit` calendar/list identifier.
pub const MAX_EK_ID_BYTES: usize = 256;

/// Non-blocking macOS TCC authorization status for a native framework domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacosAuthStatus {
    /// Full read access granted (`FullAccess` / `Authorized`).
    Authorized,
    /// Limited access granted (`CNAuthorizationStatusLimited` on macOS 15+ Contacts).
    Limited,
    /// User has not yet granted or denied permission.
    NotDetermined,
    /// User explicitly denied permission in System Settings.
    Denied,
    /// Access restricted by MDM / Screen Time / parental controls.
    Restricted,
    /// EventKit write-only access (cannot read existing events/reminders).
    WriteOnly,
}

impl MacosAuthStatus {
    /// Returns `true` if read queries are permitted by TCC.
    #[must_use]
    pub const fn is_readable(self) -> bool {
        matches!(self, Self::Authorized | Self::Limited)
    }

    /// Returns a concise human-readable label for `folio-mcp doctor`.
    #[must_use]
    pub const fn doctor_label(self) -> &'static str {
        match self {
            Self::Authorized => "Authorized",
            Self::Limited => "Authorized (limited subset)",
            Self::NotDetermined => {
                "Not determined (grant access in System Settings > Privacy & Security)"
            }
            Self::Denied => "Denied (enable in System Settings > Privacy & Security)",
            Self::Restricted => "Restricted by system policy",
            Self::WriteOnly => "Write-only (full access required for read queries)",
        }
    }
}

/// Combined TCC authorization snapshot across macOS Calendar, Reminders, and Contacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacosNativeStatus {
    /// `EventKit` Events authorization status.
    pub calendar: MacosAuthStatus,
    /// `EventKit` Reminders authorization status.
    pub reminders: MacosAuthStatus,
    /// `Contacts.framework` authorization status.
    pub contacts: MacosAuthStatus,
}

/// Builds the public [`AccountSummary`] for `macos_native` from live TCC statuses,
/// returning `None` if none of Calendar, Reminders, or Contacts has read permission.
#[must_use]
pub fn native_account_summary(status: &MacosNativeStatus) -> Option<AccountSummary> {
    let calendar = status.calendar.is_readable();
    let tasks = status.reminders.is_readable();
    let contacts = status.contacts.is_readable();
    if !calendar && !tasks && !contacts {
        return None;
    }
    Some(AccountSummary {
        id: MACOS_NATIVE_ACCOUNT_ID.to_string(),
        name: "macOS Native (Calendar, Reminders, Contacts)".to_string(),
        provider: "apple".to_string(),
        email: None,
        source: AccountSource::MacosNative,
        attention_needed: false,
        capabilities: AccountCapabilities {
            mail: false,
            calendar,
            contacts,
            tasks,
        },
    })
}

/// Builds the public [`AccountSummary`] for the optional read-only `macos_mail_app` backend.
#[must_use]
pub fn mail_app_account_summary() -> AccountSummary {
    AccountSummary {
        id: MACOS_MAIL_APP_ACCOUNT_ID.to_string(),
        name: "Apple Mail.app (Local Read-Only)".to_string(),
        provider: "apple_mail".to_string(),
        email: None,
        source: AccountSource::MacosMailApp,
        attention_needed: false,
        capabilities: AccountCapabilities {
            mail: true,
            calendar: false,
            contacts: false,
            tasks: false,
        },
    }
}

/// Formats an `EventKit` calendar or reminder-list identifier with the `ek:` prefix.
#[must_use]
pub fn format_ek_id(raw_id: &str) -> String {
    format!("{EK_ID_PREFIX}{raw_id}")
}

/// Returns `true` if `raw` begins with `ek:` (ASCII case-insensitive after trimming).
#[must_use]
pub fn has_ek_id_prefix(raw: &str) -> bool {
    raw.trim()
        .get(..EK_ID_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(EK_ID_PREFIX))
}

/// Parses an explicit `ek:<identifier>` string, returning the validated raw `EventKit` ID.
///
/// Rejects empty IDs, oversized IDs, surrounding whitespace, and control characters.
#[must_use]
pub fn parse_ek_id(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if !has_ek_id_prefix(trimmed) {
        return None;
    }
    let id = &trimmed[EK_ID_PREFIX.len()..];
    if id.is_empty()
        || id.len() > MAX_EK_ID_BYTES
        || id != id.trim()
        || id.chars().any(char::is_control)
    {
        return None;
    }
    Some(id)
}

/// Strips a leading ASCII case-insensitive `mailto:` scheme from a participant URL
/// without slicing across UTF-8 character boundaries.
#[must_use]
pub fn strip_mailto_prefix(raw: &str) -> &str {
    const PREFIX: &str = "mailto:";
    if raw
        .get(..PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
    {
        &raw[PREFIX.len()..]
    } else {
        raw
    }
}

/// Probes current non-blocking macOS TCC authorization status for EventKit and Contacts.
#[cfg(target_os = "macos")]
#[must_use]
pub fn probe_native_status() -> MacosNativeStatus {
    MacosNativeStatus {
        calendar: eventkit::calendar_auth_status(),
        reminders: eventkit::reminders_auth_status(),
        contacts: contacts::contacts_auth_status(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ek_id_helpers_handle_case_and_reject_malformed_inputs() {
        assert_eq!(format_ek_id("ABC-123"), "ek:ABC-123");
        assert!(has_ek_id_prefix("ek:ABC-123"));
        assert!(has_ek_id_prefix("  EK:ABC-123  "));
        assert!(!has_ek_id_prefix("https://cal.example.com/"));

        assert_eq!(parse_ek_id("ek:ABC-123"), Some("ABC-123"));
        assert_eq!(parse_ek_id("EK:ABC-123"), Some("ABC-123"));
        assert_eq!(parse_ek_id("ek:"), None);
        assert_eq!(parse_ek_id("ek: bad"), None);
        assert_eq!(parse_ek_id("ek:bad\nid"), None);
        assert_eq!(parse_ek_id(&format!("ek:{}", "a".repeat(300))), None);
    }

    #[test]
    fn strip_mailto_prefix_handles_ascii_and_multibyte_utf8_boundaries() {
        assert_eq!(
            strip_mailto_prefix("mailto:alice@example.com"),
            "alice@example.com"
        );
        assert_eq!(
            strip_mailto_prefix("MAILTO:bob@example.com"),
            "bob@example.com"
        );
        // Byte index 7 falls inside multi-byte UTF-8 characters; must never panic.
        assert_eq!(strip_mailto_prefix("foo://é"), "foo://é");
        assert_eq!(strip_mailto_prefix("x://🎉"), "x://🎉");
        assert_eq!(strip_mailto_prefix("urn:😀x"), "urn:😀x");
        assert_eq!(strip_mailto_prefix("x:日本語"), "x:日本語");
        assert_eq!(strip_mailto_prefix("short"), "short");
    }

    #[test]
    fn native_account_summary_reflects_tcc_readability() {
        let denied = MacosNativeStatus {
            calendar: MacosAuthStatus::Denied,
            reminders: MacosAuthStatus::NotDetermined,
            contacts: MacosAuthStatus::Restricted,
        };
        assert!(native_account_summary(&denied).is_none());

        let partial = MacosNativeStatus {
            calendar: MacosAuthStatus::Authorized,
            reminders: MacosAuthStatus::WriteOnly,
            contacts: MacosAuthStatus::Limited,
        };
        let summary = native_account_summary(&partial).expect("authorized summary");
        assert_eq!(summary.id, MACOS_NATIVE_ACCOUNT_ID);
        assert_eq!(summary.source, AccountSource::MacosNative);
        assert!(summary.capabilities.calendar);
        assert!(summary.capabilities.contacts);
        assert!(!summary.capabilities.tasks);
        assert!(!summary.capabilities.mail);
    }
}
