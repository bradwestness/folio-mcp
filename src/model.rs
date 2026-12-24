//! Core PIM data models exposed through MCP tools and internal adapters.

use serde::{Deserialize, Serialize};

use crate::sanitize::SecretString;

/// Origin of a discovered account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountSource {
    /// Discovered automatically from GNOME Online Accounts over D-Bus.
    GnomeOnlineAccounts,
    /// Discovered from Linux Evolution Data Server (EDS) over D-Bus.
    EvolutionDataServer,
    /// Discovered from KDE `KAccounts` (`libaccounts-glib/accounts.db` + `signond` D-Bus).
    KdeKAccounts,
    /// Discovered from KDE Akonadi resource `KConfig` files + `KWallet` D-Bus.
    KdeAkonadi,
    /// Discovered natively on macOS via `EventKit` (Calendar & Reminders) and `Contacts.framework`.
    MacosNative,
    /// Read-only local macOS Apple Mail.app (`Envelope Index` + `.emlx`) store.
    MacosMailApp,
    /// Optional read-only local Windows Classic Outlook COM (`Outlook.Application`) adapter.
    WindowsOutlook,
    /// Configured manually in `~/.config/folio-mcp/config.toml`.
    ManualConfig,
}

/// Capabilities available on a given account.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCapabilities {
    /// Account supports IMAP mail reading/searching.
    pub mail: bool,
    /// Account supports CalDAV calendar queries.
    pub calendar: bool,
    /// Account supports CardDAV contacts queries.
    pub contacts: bool,
    /// Account supports Tasks (`VTODO` via CalDAV or Google Tasks API).
    pub tasks: bool,
}

/// Public, secret-free summary of a configured account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    /// Stable account identifier passed to other tools.
    pub id: String,
    /// Human-readable display label.
    pub name: String,
    /// Provider type (e.g. `google`, `imap_smtp`, `nextcloud`, `manual`).
    pub provider: String,
    /// Primary email address or username if known.
    pub email: Option<String>,
    /// Where the account was discovered from.
    pub source: AccountSource,
    /// Whether the OS backend flagged this account as needing re-authentication.
    pub attention_needed: bool,
    /// Enabled PIM capabilities.
    pub capabilities: AccountCapabilities,
}

/// Authentication mechanism for protocol clients.
#[derive(Debug, Clone)]
pub enum AuthMethod {
    /// OAuth 2.0 Bearer / SASL `XOAUTH2` access token.
    OAuth2Bearer {
        username: String,
        access_token: SecretString,
    },
    /// Standard username + password (IMAP `LOGIN` / HTTP Basic).
    Password {
        username: String,
        password: SecretString,
    },
}

/// Resolved connection parameters for an account's IMAP mailbox.
#[derive(Debug, Clone)]
pub struct ImapEndpoint {
    /// IMAP hostname (e.g. `imap.gmail.com`).
    pub host: String,
    /// IMAP TCP port (typically `993`).
    pub port: u16,
    /// Whether to use implicit TLS (`IMAPS`, port 993).
    pub use_tls: bool,
    /// Resolved authentication material.
    pub auth: AuthMethod,
}

/// Resolved connection parameters for an account's outbound SMTP server.
#[derive(Debug, Clone)]
pub struct SmtpEndpoint {
    /// SMTP hostname (e.g. `smtp.gmail.com`).
    pub host: String,
    /// SMTP TCP port (`465` for implicit TLS, `587` for STARTTLS).
    pub port: u16,
    /// Use implicit TLS on connect (port 465). When `false`, upgrades via `STARTTLS`.
    pub use_implicit_tls: bool,
    /// Sender email address for `MAIL FROM` and the `From` header.
    pub from_address: String,
    /// Resolved authentication material.
    pub auth: AuthMethod,
}

/// Resolved connection parameters for an HTTP DAV or REST endpoint.
#[derive(Debug, Clone)]
pub struct HttpEndpoint {
    /// Base URL for the service.
    pub base_url: String,
    /// Resolved authentication material.
    pub auth: AuthMethod,
}

/// Summary of an IMAP mailbox/folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxSummary {
    /// Mailbox name (e.g. `INBOX`, `[Gmail]/Sent Mail`).
    pub name: String,
    /// Hierarchy delimiter if advertised by server.
    pub delimiter: Option<String>,
    /// IMAP attributes (e.g. `\Inbox`, `\Sent`, `\Noselect`).
    pub attributes: Vec<String>,
}

/// Compact summary of a mail message returned from search/listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageSummary {
    /// Mailbox containing this message.
    pub mailbox: String,
    /// IMAP UID within the mailbox.
    pub uid: u32,
    /// RFC 5322 `Message-ID` header if present.
    pub message_id: Option<String>,
    /// Gmail thread ID (`X-GM-THRID`) when available.
    pub thread_id: Option<String>,
    /// Subject line.
    pub subject: String,
    /// Sender display/address string.
    pub from: String,
    /// Primary recipients.
    pub to: Vec<String>,
    /// ISO-8601 timestamp if parseable, otherwise raw Date header.
    pub date: Option<String>,
    /// IMAP flags (e.g. `\Seen`, `\Flagged`).
    pub flags: Vec<String>,
    /// Gmail labels (`X-GM-LABELS`) when available.
    pub labels: Vec<String>,
    /// Short plain-text snippet if fetched.
    pub snippet: Option<String>,
}

/// Metadata for a message attachment (binary bodies are never dumped inline).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    /// Filename if provided.
    pub filename: Option<String>,
    /// MIME content type (e.g. `application/pdf`).
    pub content_type: String,
    /// Size in bytes.
    pub size_bytes: usize,
}

/// Full parsed details of a single email message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageDetail {
    /// Header/envelope summary.
    pub summary: MessageSummary,
    /// CC recipients.
    pub cc: Vec<String>,
    /// `In-Reply-To` header if present.
    pub in_reply_to: Option<String>,
    /// Sanitized plain-text body.
    pub body_text: String,
    /// Attachment metadata list.
    pub attachments: Vec<AttachmentMeta>,
}

/// Summary of a calendar collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarSummary {
    /// Calendar URL/ID used when querying events.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Optional calendar description.
    pub description: Option<String>,
    /// Supported iCalendar component types (e.g. `VEVENT`, `VTODO`).
    pub components: Vec<String>,
}

/// Parsed calendar event (`VEVENT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarEvent {
    /// iCalendar `UID`.
    pub uid: String,
    /// Parent calendar ID.
    pub calendar_id: String,
    /// Event title (`SUMMARY`).
    pub summary: String,
    /// Start date/time string (ISO-8601 when parseable).
    pub start: Option<String>,
    /// End date/time string (ISO-8601 when parseable).
    pub end: Option<String>,
    /// Whether this is an all-day (`VALUE=DATE`) event.
    pub all_day: bool,
    /// Event location if set.
    pub location: Option<String>,
    /// Sanitized description if set.
    pub description: Option<String>,
    /// Organizer email/name if set.
    pub organizer: Option<String>,
    /// Attendee addresses/names.
    pub attendees: Vec<String>,
    /// Event status (`CONFIRMED`, `TENTATIVE`, `CANCELLED`).
    pub status: Option<String>,
    /// Raw recurrence rule (`RRULE`) if recurring.
    pub recurrence_rule: Option<String>,
    /// Recurrence instance identifier (`RECURRENCE-ID`) for expanded or overridden occurrences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurrence_id: Option<String>,
}

/// Summary or full record of a contact (`VCARD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRecord {
    /// Contact `UID` or resource href.
    pub id: String,
    /// Formatted full name (`FN`).
    pub full_name: String,
    /// Email addresses.
    pub emails: Vec<String>,
    /// Phone numbers.
    pub phones: Vec<String>,
    /// Organization / company (`ORG`).
    pub organization: Option<String>,
    /// Job title (`TITLE`).
    pub title: Option<String>,
    /// Sanitized notes (`NOTE`).
    pub note: Option<String>,
}

/// Summary of a task list (Google Tasks list or CalDAV `VTODO` collection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskListSummary {
    /// Stable list identifier or CalDAV URL.
    pub id: String,
    /// Human-readable title.
    pub name: String,
}

/// A task / to-do item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskItem {
    /// Task identifier.
    pub id: String,
    /// Owning task list ID.
    pub list_id: String,
    /// Task title / summary.
    pub title: String,
    /// Sanitized notes / description.
    pub notes: Option<String>,
    /// Status (e.g. `needsAction`, `completed`, `IN-PROCESS`).
    pub status: Option<String>,
    /// Due timestamp or date if set.
    pub due: Option<String>,
    /// Completion timestamp if completed.
    pub completed: Option<String>,
}
