//! IMAP TLS transport, timeouts, bounded error formatting, and authentication helpers.

use std::fmt::{self, Write as _};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_imap::Authenticator;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::error::{FolioError, Result};
use crate::mail::mime::format_xoauth2_payload;
use crate::mail::stream::BoundedReadStream;
use crate::model::{AuthMethod, ImapEndpoint};
use crate::sanitize::{is_invisible_format_char, sanitize_single_line};

/// Authenticated TLS IMAP session protected by a cumulative wire-read byte cap
/// and IMAP literal-length pre-allocation guard.
pub(crate) type TlsImapSession = async_imap::Session<BoundedReadStream<TlsStream<TcpStream>>>;

pub(crate) const IMAP_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const IMAP_OPERATION_TIMEOUT: Duration = Duration::from_secs(45);
const IMAP_LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) const MAX_IMAP_LIST_MAILBOXES: usize = 2048;
pub(crate) const MAX_IMAP_FETCH_FRAMES: usize = 1024;
pub(crate) const MAX_IMAP_ERROR_DETAIL_CHARS: usize = 256;

pub(crate) const MAX_IMAP_DEFAULT_READ_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_IMAP_READ_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_IMAP_SEARCH_READ_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_IMAP_THREAD_READ_BYTES: usize = 64 * 1024 * 1024;

struct BoundedSanitizingWriter {
    out: String,
    max_chars: usize,
    char_count: usize,
    truncated: bool,
    prev_cr: bool,
}

impl BoundedSanitizingWriter {
    fn new(max_chars: usize) -> Self {
        Self {
            out: String::with_capacity(max_chars.min(512)),
            max_chars,
            char_count: 0,
            truncated: false,
            prev_cr: false,
        }
    }

    fn finish(self) -> String {
        let trimmed = self.out.trim();
        if self.truncated {
            format!(
                "{trimmed} [... truncated at {} characters ...]",
                self.max_chars
            )
        } else {
            trimmed.to_string()
        }
    }
}

impl fmt::Write for BoundedSanitizingWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.truncated {
            return Ok(());
        }
        for ch in s.chars() {
            if self.prev_cr && ch == '\n' {
                self.prev_cr = false;
                continue;
            }
            self.prev_cr = ch == '\r';
            let normalized = match ch {
                '\r' | '\n' | '\t' => ' ',
                c if c.is_control() || is_invisible_format_char(c) => continue,
                c => c,
            };
            if self.char_count >= self.max_chars {
                self.truncated = true;
                break;
            }
            self.out.push(normalized);
            self.char_count += 1;
        }
        Ok(())
    }
}

/// Formats an untrusted IMAP wire/parser error into a bounded, single-line,
/// prompt-injection-sanitized [`FolioError::Protocol`] without allocating unbounded strings.
pub(crate) fn protocol_err(context: &str, detail: impl fmt::Display) -> FolioError {
    let safe_context = sanitize_single_line(context, MAX_IMAP_ERROR_DETAIL_CHARS);
    let mut writer = BoundedSanitizingWriter::new(MAX_IMAP_ERROR_DETAIL_CHARS);
    let _ = write!(&mut writer, "{detail}");
    let safe_detail = writer.finish();
    if safe_detail.is_empty() {
        FolioError::Protocol(format!("{safe_context} failed"))
    } else {
        FolioError::Protocol(format!("{safe_context} failed: {safe_detail}"))
    }
}

struct XOAuth2Authenticator {
    payload: String,
    sent: bool,
}

impl fmt::Debug for XOAuth2Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XOAuth2Authenticator")
            .field("payload", &"[REDACTED]")
            .field("sent", &self.sent)
            .finish()
    }
}

impl Authenticator for XOAuth2Authenticator {
    type Response = String;

    fn process(&mut self, _challenge: &[u8]) -> Self::Response {
        if self.sent {
            // Respond with an empty line to terminate SASL error-challenge continuations.
            String::new()
        } else {
            self.sent = true;
            self.payload.clone()
        }
    }
}

pub(crate) async fn imap_timeout<T, F>(stage: &str, fut: F) -> Result<T>
where
    F: Future<Output = T>,
{
    timeout(IMAP_TIMEOUT, fut)
        .await
        .map_err(|_| FolioError::Protocol(format!("IMAP {stage} timed out")))
}

pub(crate) async fn imap_timeout_at<T, F>(stage: &str, deadline: Instant, fut: F) -> Result<T>
where
    F: Future<Output = T>,
{
    timeout_at(deadline, fut)
        .await
        .map_err(|_| FolioError::Protocol(format!("IMAP {stage} timed out")))
}

pub(crate) async fn logout_with_timeout(session: &mut TlsImapSession) {
    let _ = timeout(IMAP_LOGOUT_TIMEOUT, session.logout()).await;
}

pub(crate) fn default_root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

pub(crate) async fn connect_and_authenticate(
    endpoint: &ImapEndpoint,
    roots: RootCertStore,
) -> Result<TlsImapSession> {
    connect_and_authenticate_with_budget(endpoint, roots, MAX_IMAP_DEFAULT_READ_BYTES).await
}

/// Builds a `rustls` client configuration backed by `ring` (kept instead of `aws-lc-rs`
/// so cross-platform Linux/macOS/Windows builds remain free of CMake/NASM dependencies).
pub(crate) fn build_client_tls_config(roots: RootCertStore) -> Result<ClientConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| protocol_err("TLS protocol config", err))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

pub(crate) async fn connect_and_authenticate_with_budget(
    endpoint: &ImapEndpoint,
    roots: RootCertStore,
    max_read_bytes: usize,
) -> Result<TlsImapSession> {
    if !endpoint.use_tls {
        return Err(FolioError::Protocol(
            "refusing unencrypted plaintext IMAP connection; TLS (port 993) is required".into(),
        ));
    }

    let addr = format!("{}:{}", endpoint.host, endpoint.port);
    let tcp = imap_timeout("TCP connect", TcpStream::connect(&addr))
        .await?
        .map_err(|err| protocol_err(&format!("IMAP TCP connect to {addr}"), err))?;

    let tls_config = build_client_tls_config(roots)?;
    let connector = TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from(endpoint.host.clone()).map_err(|err| {
        protocol_err(&format!("invalid TLS server name '{}'", endpoint.host), err)
    })?;

    let tls_stream = imap_timeout("TLS handshake", connector.connect(server_name, tcp))
        .await?
        .map_err(|err| protocol_err("IMAP TLS handshake", err))?;

    let bounded_stream = BoundedReadStream::new(tls_stream, max_read_bytes);
    let mut client = async_imap::Client::new(bounded_stream);
    let _greeting = imap_timeout("greeting", client.read_response())
        .await?
        .map_err(|err| protocol_err("IMAP server greeting", err))?;

    match &endpoint.auth {
        AuthMethod::OAuth2Bearer {
            username,
            access_token,
        } => {
            let authenticator = XOAuth2Authenticator {
                payload: format_xoauth2_payload(username, access_token.expose()),
                sent: false,
            };
            imap_timeout(
                "XOAUTH2 auth",
                client.authenticate("XOAUTH2", authenticator),
            )
            .await?
            .map_err(|(err, _)| redact_imap_auth_error("XOAUTH2", &err))
        }
        AuthMethod::Password { username, password } => {
            imap_timeout("LOGIN auth", client.login(username, password.expose()))
                .await?
                .map_err(|(err, _)| redact_imap_auth_error("LOGIN", &err))
        }
    }
}

fn redact_imap_auth_error(mechanism: &str, err: &async_imap::error::Error) -> FolioError {
    let reason = match err {
        async_imap::error::Error::No(_) => "rejected by server (NO)",
        async_imap::error::Error::Bad(_) => "rejected by server (BAD)",
        async_imap::error::Error::Io(_) => "I/O error during authentication",
        async_imap::error::Error::ConnectionLost => "connection closed by server",
        _ => "authentication failed",
    };
    FolioError::Protocol(format!("IMAP {mechanism} authentication failed: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_err_sanitizes_and_bounds_huge_untrusted_details() {
        let huge = format!(
            "bad\u{202E}\u{E0049}\u{0007}\r\nline2 {}",
            "X".repeat(10_000)
        );
        let err = protocol_err("IMAP FETCH", &huge);
        let msg = err.to_string();
        assert!(!msg.contains('\u{202E}'));
        assert!(!msg.contains('\u{E0049}'));
        assert!(!msg.contains('\u{0007}'));
        assert!(!msg.contains('\n'));
        assert!(!msg.contains('\r'));
        assert!(msg.contains("truncated at 256 characters"));
        assert!(msg.chars().count() < 360, "error message too long: {msg}");
    }
}
