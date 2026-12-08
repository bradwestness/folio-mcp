//! Typed errors for `folio-mcp`.

use thiserror::Error;

/// Unified error type across account discovery, protocol clients, and MCP dispatch.
#[derive(Debug, Error)]
pub enum FolioError {
    /// Requested account was not found or is disabled by policy.
    #[error("account not found: {0}")]
    AccountNotFound(String),

    /// Account exists but does not support the requested capability (mail, calendar, etc.).
    #[error("account '{account}' does not have {capability} enabled")]
    UnsupportedCapability {
        account: String,
        capability: &'static str,
    },

    /// Requested write operation is disabled by default read-only policy.
    #[error("write scope '{0}' is disabled (enable via CLI flag or [writes] in config.toml)")]
    WriteDisabled(&'static str),

    /// Invalid user/tool argument.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Configuration file error.
    #[error("configuration error: {0}")]
    Config(String),

    /// OS account broker (GNOME Online Accounts, keyring, etc.) error.
    #[error("credential/account backend error: {0}")]
    Backend(String),

    /// Network, TLS, or protocol client error (IMAP, CalDAV, CardDAV, HTTP).
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Parsing error for MIME, XML/WebDAV, iCalendar, or vCard payloads.
    #[error("parse error: {0}")]
    Parse(String),
}

/// Convenience result alias for library functions.
pub type Result<T> = std::result::Result<T, FolioError>;
