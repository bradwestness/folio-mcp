//! Read-only IMAP client (`async-imap` + `rustls` + `XOAUTH2` / `LOGIN`).
//!
//! Strictly uses `EXAMINE` (read-only mailbox selection) and `BODY.PEEK[...]` so
//! inspecting email never marks messages read, moves mail, or expunges anything.

pub mod mime;
pub mod smtp;
pub mod write;

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_imap::Authenticator;
use futures_util::TryStreamExt;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::error::{FolioError, Result};
use crate::mail::mime::{
    MailSearchQuery, build_imap_search_criteria, format_xoauth2_payload, parse_message_detail,
    parse_message_summary,
};
use crate::model::{AuthMethod, ImapEndpoint, MailboxSummary, MessageDetail, MessageSummary};

pub(crate) type TlsImapSession = async_imap::Session<TlsStream<TcpStream>>;

pub(crate) const IMAP_TIMEOUT: Duration = Duration::from_secs(20);
const IMAP_LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const MAX_IMAP_LIST_MAILBOXES: usize = 2048;
pub(crate) const MAX_IMAP_FETCH_FRAMES: usize = 1024;
const MAX_IMAP_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_IMAP_THREAD_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_IMAP_THREAD_MESSAGES: usize = 50;

struct XOAuth2Authenticator {
    payload: String,
    sent: bool,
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

pub(crate) async fn logout_with_timeout(session: &mut TlsImapSession) {
    let _ = timeout(IMAP_LOGOUT_TIMEOUT, session.logout()).await;
}

/// Lists all mailboxes/folders visible on the IMAP account.
pub async fn list_mailboxes(endpoint: &ImapEndpoint) -> Result<Vec<MailboxSummary>> {
    list_mailboxes_with_roots(endpoint, default_root_store()).await
}

/// Lists mailboxes using a custom TLS [`RootCertStore`] (enables offline loopback TLS tests).
pub async fn list_mailboxes_with_roots(
    endpoint: &ImapEndpoint,
    roots: RootCertStore,
) -> Result<Vec<MailboxSummary>> {
    let mut session = connect_and_authenticate(endpoint, roots).await?;
    let mut mailboxes = Vec::new();
    {
        let mut stream = imap_timeout("LIST", session.list(None, Some("*")))
            .await?
            .map_err(|err| FolioError::Protocol(format!("IMAP LIST failed: {err}")))?;
        while let Some(name) = imap_timeout("LIST stream", stream.try_next())
            .await?
            .map_err(|err| FolioError::Protocol(format!("IMAP LIST stream error: {err}")))?
        {
            if mailboxes.len() >= MAX_IMAP_LIST_MAILBOXES {
                return Err(FolioError::Protocol(
                    "IMAP LIST exceeded maximum mailbox count".into(),
                ));
            }
            mailboxes.push(MailboxSummary {
                name: name.name().to_string(),
                delimiter: name.delimiter().map(ToString::to_string),
                attributes: name.attributes().iter().map(|a| format!("{a:?}")).collect(),
            });
        }
    }
    logout_with_timeout(&mut session).await;
    Ok(mailboxes)
}

/// Searches messages in a mailbox (read-only) and returns newest-first summaries.
pub async fn search_messages(
    endpoint: &ImapEndpoint,
    params: &MailSearchQuery,
    limit: usize,
) -> Result<Vec<MessageSummary>> {
    search_messages_with_roots(endpoint, params, limit, default_root_store()).await
}

/// Searches messages using a custom TLS [`RootCertStore`] (enables offline loopback TLS tests).
pub async fn search_messages_with_roots(
    endpoint: &ImapEndpoint,
    params: &MailSearchQuery,
    limit: usize,
    roots: RootCertStore,
) -> Result<Vec<MessageSummary>> {
    let mut session = connect_and_authenticate(endpoint, roots).await?;
    let supports_gmail = has_gmail_extensions(&mut session).await?;
    let mailbox = params.mailbox.as_deref().unwrap_or("INBOX");

    imap_timeout("EXAMINE", session.examine(mailbox))
        .await?
        .map_err(|err| FolioError::Protocol(format!("IMAP EXAMINE '{mailbox}' failed: {err}")))?;

    let criteria = build_imap_search_criteria(params, supports_gmail);
    let mut uids: Vec<u32> = imap_timeout("UID SEARCH", session.uid_search(&criteria))
        .await?
        .map_err(|err| FolioError::Protocol(format!("IMAP UID SEARCH failed: {err}")))?
        .into_iter()
        .collect();
    uids.sort_unstable_by(|a, b| b.cmp(a));
    uids.truncate(limit);

    if uids.is_empty() {
        logout_with_timeout(&mut session).await;
        return Ok(Vec::new());
    }

    let uid_set = join_uid_set(&uids);
    let fetch_query = if supports_gmail {
        "(UID FLAGS X-GM-MSGID X-GM-LABELS BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])"
    } else {
        "(UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])"
    };

    let requested_uids: BTreeSet<u32> = uids.iter().copied().collect();
    let mut seen_uids = BTreeSet::new();
    let mut results = Vec::with_capacity(uids.len());
    {
        let mut fetches = imap_timeout("UID FETCH", session.uid_fetch(&uid_set, fetch_query))
            .await?
            .map_err(|err| FolioError::Protocol(format!("IMAP UID FETCH headers failed: {err}")))?;
        let mut frames = 0usize;
        while let Some(fetch) = imap_timeout("FETCH stream", fetches.try_next())
            .await?
            .map_err(|err| FolioError::Protocol(format!("IMAP FETCH stream error: {err}")))?
        {
            frames += 1;
            if frames > MAX_IMAP_FETCH_FRAMES {
                return Err(FolioError::Protocol(
                    "IMAP FETCH exceeded maximum response frame count".into(),
                ));
            }
            let Some(raw) = fetch.header().or_else(|| fetch.body()) else {
                continue;
            };
            let Some(uid) = fetch.uid else {
                continue;
            };
            if !requested_uids.contains(&uid) || !seen_uids.insert(uid) {
                continue;
            }
            let flags = fetch.flags().map(|f| format!("{f:?}")).collect();
            let labels = fetch
                .gmail_labels()
                .map_or_default(|list| list.iter().map(ToString::to_string).collect());
            results.push(parse_message_summary(
                mailbox, uid, raw, flags, None, labels, false,
            ));
        }
    }

    // Preserve newest-first UID ordering.
    results.sort_by_key(|m| std::cmp::Reverse(m.uid));
    logout_with_timeout(&mut session).await;
    Ok(results)
}

/// Fetches and parses a single message by UID (strictly read-only `EXAMINE` + `BODY.PEEK[]`).
pub async fn read_message(
    endpoint: &ImapEndpoint,
    mailbox: &str,
    uid: u32,
    max_body_chars: usize,
) -> Result<MessageDetail> {
    read_message_with_roots(endpoint, mailbox, uid, max_body_chars, default_root_store()).await
}

/// Fetches a single message using a custom TLS [`RootCertStore`] (enables offline loopback TLS tests).
pub async fn read_message_with_roots(
    endpoint: &ImapEndpoint,
    mailbox: &str,
    uid: u32,
    max_body_chars: usize,
    roots: RootCertStore,
) -> Result<MessageDetail> {
    let mut session = connect_and_authenticate(endpoint, roots).await?;
    let supports_gmail = has_gmail_extensions(&mut session).await?;

    imap_timeout("EXAMINE", session.examine(mailbox))
        .await?
        .map_err(|err| FolioError::Protocol(format!("IMAP EXAMINE '{mailbox}' failed: {err}")))?;

    let fetch_query = if supports_gmail {
        format!("(UID FLAGS X-GM-MSGID X-GM-LABELS BODY.PEEK[]<0.{MAX_IMAP_MESSAGE_BYTES}>)")
    } else {
        format!("(UID FLAGS BODY.PEEK[]<0.{MAX_IMAP_MESSAGE_BYTES}>)")
    };

    let uid_str = uid.to_string();
    let detail = {
        let mut fetches = imap_timeout("UID FETCH", session.uid_fetch(&uid_str, &fetch_query))
            .await?
            .map_err(|err| FolioError::Protocol(format!("IMAP UID FETCH {uid} failed: {err}")))?;
        let mut matched: Option<MessageDetail> = None;
        let mut fallback: Option<MessageDetail> = None;
        let mut frames = 0usize;
        while let Some(fetch) = imap_timeout("FETCH stream", fetches.try_next())
            .await?
            .map_err(|err| FolioError::Protocol(format!("IMAP FETCH stream error: {err}")))?
        {
            frames += 1;
            if frames > MAX_IMAP_FETCH_FRAMES {
                return Err(FolioError::Protocol(
                    "IMAP FETCH exceeded maximum response frame count".into(),
                ));
            }
            let Some(raw) = fetch.body() else {
                continue;
            };
            let bounded = &raw[..raw.len().min(MAX_IMAP_MESSAGE_BYTES)];
            let target = if fetch.uid == Some(uid) {
                &mut matched
            } else if fetch.uid.is_none() && matched.is_none() && fallback.is_none() {
                &mut fallback
            } else {
                continue;
            };
            *target = Some(build_fetched_detail(
                mailbox,
                uid,
                bounded,
                &fetch,
                None,
                max_body_chars,
            ));
        }
        matched.or(fallback).ok_or_else(|| {
            FolioError::InvalidArgument(format!("message UID {uid} not found in '{mailbox}'"))
        })?
    };

    logout_with_timeout(&mut session).await;
    Ok(detail)
}

/// Reads all messages belonging to a Gmail thread ID (`X-GM-THRID`) in chronological order.
pub async fn read_thread(
    endpoint: &ImapEndpoint,
    mailbox: &str,
    thread_id: &str,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<MessageDetail>> {
    read_thread_with_roots(
        endpoint,
        mailbox,
        thread_id,
        limit,
        max_body_chars,
        default_root_store(),
    )
    .await
}

/// Reads a Gmail thread using a custom TLS [`RootCertStore`] (enables offline loopback TLS tests).
pub async fn read_thread_with_roots(
    endpoint: &ImapEndpoint,
    mailbox: &str,
    thread_id: &str,
    limit: usize,
    max_body_chars: usize,
    roots: RootCertStore,
) -> Result<Vec<MessageDetail>> {
    let cleaned_id = thread_id.trim();
    if cleaned_id.is_empty() || !cleaned_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(FolioError::InvalidArgument(
            "thread_id must be a numeric Gmail thread ID (X-GM-THRID)".into(),
        ));
    }

    let mut session = connect_and_authenticate(endpoint, roots).await?;
    if !has_gmail_extensions(&mut session).await? {
        logout_with_timeout(&mut session).await;
        return Err(FolioError::Protocol(
            "server does not advertise Gmail X-GM-EXT-1 threading; use read_message by UID".into(),
        ));
    }

    imap_timeout("EXAMINE", session.examine(mailbox))
        .await?
        .map_err(|err| FolioError::Protocol(format!("IMAP EXAMINE '{mailbox}' failed: {err}")))?;

    let criteria = format!("X-GM-THRID {cleaned_id}");
    let mut uids: Vec<u32> = imap_timeout("thread UID SEARCH", session.uid_search(&criteria))
        .await?
        .map_err(|err| FolioError::Protocol(format!("IMAP thread search failed: {err}")))?
        .into_iter()
        .collect();
    uids.sort_unstable();
    let effective_limit = limit.min(MAX_IMAP_THREAD_MESSAGES);
    if uids.len() > effective_limit {
        let start = uids.len() - effective_limit;
        uids = uids[start..].to_vec();
    }

    if uids.is_empty() {
        logout_with_timeout(&mut session).await;
        return Ok(Vec::new());
    }

    let requested_uids: BTreeSet<u32> = uids.iter().copied().collect();
    let mut seen_uids = BTreeSet::new();
    let uid_set = join_uid_set(&uids);
    let fetch_query = format!(
        "(UID FLAGS X-GM-MSGID X-GM-LABELS BODY.PEEK[]<0.{MAX_IMAP_THREAD_MESSAGE_BYTES}>)"
    );
    let mut messages = Vec::with_capacity(uids.len());
    {
        let mut fetches = imap_timeout(
            "thread UID FETCH",
            session.uid_fetch(&uid_set, &fetch_query),
        )
        .await?
        .map_err(|err| FolioError::Protocol(format!("IMAP thread FETCH failed: {err}")))?;
        let mut frames = 0usize;
        while let Some(fetch) = imap_timeout("FETCH stream", fetches.try_next())
            .await?
            .map_err(|err| FolioError::Protocol(format!("IMAP FETCH stream error: {err}")))?
        {
            frames += 1;
            if frames > MAX_IMAP_FETCH_FRAMES {
                return Err(FolioError::Protocol(
                    "IMAP thread FETCH exceeded maximum response frame count".into(),
                ));
            }
            let Some(raw) = fetch.body() else {
                continue;
            };
            let Some(uid) = fetch.uid else {
                continue;
            };
            if !requested_uids.contains(&uid) || !seen_uids.insert(uid) {
                continue;
            }
            let bounded = &raw[..raw.len().min(MAX_IMAP_THREAD_MESSAGE_BYTES)];
            messages.push(build_fetched_detail(
                mailbox,
                uid,
                bounded,
                &fetch,
                Some(cleaned_id.to_string()),
                max_body_chars,
            ));
        }
    }

    messages.sort_by_key(|m| m.summary.uid);
    logout_with_timeout(&mut session).await;
    Ok(messages)
}

fn build_fetched_detail(
    mailbox: &str,
    uid: u32,
    raw: &[u8],
    fetch: &async_imap::types::Fetch,
    thread_id: Option<String>,
    max_body_chars: usize,
) -> MessageDetail {
    let flags = fetch.flags().map(|f| format!("{f:?}")).collect();
    let labels = fetch
        .gmail_labels()
        .map_or_default(|list| list.iter().map(ToString::to_string).collect());
    parse_message_detail(mailbox, uid, raw, flags, thread_id, labels, max_body_chars)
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
    if !endpoint.use_tls {
        return Err(FolioError::Protocol(
            "refusing unencrypted plaintext IMAP connection; TLS (port 993) is required".into(),
        ));
    }

    let addr = format!("{}:{}", endpoint.host, endpoint.port);
    let tcp = imap_timeout("TCP connect", TcpStream::connect(&addr))
        .await?
        .map_err(|err| FolioError::Protocol(format!("IMAP TCP connect to {addr} failed: {err}")))?;

    let tls_config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from(endpoint.host.clone()).map_err(|err| {
        FolioError::Protocol(format!(
            "invalid TLS server name '{}': {err}",
            endpoint.host
        ))
    })?;

    let tls_stream = imap_timeout("TLS handshake", connector.connect(server_name, tcp))
        .await?
        .map_err(|err| FolioError::Protocol(format!("IMAP TLS handshake failed: {err}")))?;

    let mut client = async_imap::Client::new(tls_stream);
    let _greeting = imap_timeout("greeting", client.read_response())
        .await?
        .map_err(|err| FolioError::Protocol(format!("IMAP server greeting failed: {err}")))?;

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

pub(crate) async fn has_gmail_extensions(session: &mut TlsImapSession) -> Result<bool> {
    let caps = imap_timeout("CAPABILITY", session.capabilities())
        .await?
        .map_err(|err| FolioError::Protocol(format!("IMAP CAPABILITY failed: {err}")))?;
    if caps.is_empty() {
        return Err(FolioError::Protocol(
            "IMAP CAPABILITY failed: server returned no capabilities or closed connection".into(),
        ));
    }
    Ok(caps.has_str("X-GM-EXT-1"))
}

fn join_uid_set(uids: &[u32]) -> String {
    uids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}
