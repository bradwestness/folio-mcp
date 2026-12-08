//! Read-only IMAP client (`async-imap` + `rustls` + `XOAUTH2` / `LOGIN`).
//!
//! Strictly uses `EXAMINE` (read-only mailbox selection) and `BODY.PEEK[...]` so
//! inspecting email never marks messages read, moves mail, or expunges anything.

pub mod mime;

use std::sync::Arc;

use async_imap::Authenticator;
use futures_util::TryStreamExt;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::error::{FolioError, Result};
use crate::mail::mime::{
    MailSearchQuery, build_imap_search_criteria, format_xoauth2_payload, parse_message_detail,
    parse_message_summary,
};
use crate::model::{AuthMethod, ImapEndpoint, MailboxSummary, MessageDetail, MessageSummary};

type TlsImapSession = async_imap::Session<TlsStream<TcpStream>>;

struct XOAuth2Authenticator {
    payload: String,
}

impl Authenticator for XOAuth2Authenticator {
    type Response = String;

    fn process(&mut self, _challenge: &[u8]) -> Self::Response {
        self.payload.clone()
    }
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
        let mut stream = session
            .list(None, Some("*"))
            .await
            .map_err(|err| FolioError::Protocol(format!("IMAP LIST failed: {err}")))?;
        while let Some(name) = stream
            .try_next()
            .await
            .map_err(|err| FolioError::Protocol(format!("IMAP LIST stream error: {err}")))?
        {
            mailboxes.push(MailboxSummary {
                name: name.name().to_string(),
                delimiter: name.delimiter().map(ToString::to_string),
                attributes: name.attributes().iter().map(|a| format!("{a:?}")).collect(),
            });
        }
    }
    let _ = session.logout().await;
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
    let supports_gmail = has_gmail_extensions(&mut session).await;
    let mailbox = params.mailbox.as_deref().unwrap_or("INBOX");

    session
        .examine(mailbox)
        .await
        .map_err(|err| FolioError::Protocol(format!("IMAP EXAMINE '{mailbox}' failed: {err}")))?;

    let criteria = build_imap_search_criteria(params, supports_gmail);
    let mut uids: Vec<u32> = session
        .uid_search(&criteria)
        .await
        .map_err(|err| FolioError::Protocol(format!("IMAP UID SEARCH failed: {err}")))?
        .into_iter()
        .collect();
    uids.sort_unstable_by(|a, b| b.cmp(a));
    uids.truncate(limit);

    if uids.is_empty() {
        let _ = session.logout().await;
        return Ok(Vec::new());
    }

    let uid_set = join_uid_set(&uids);
    let fetch_query = if supports_gmail {
        "(UID FLAGS X-GM-MSGID X-GM-LABELS BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])"
    } else {
        "(UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])"
    };

    let mut results = Vec::with_capacity(uids.len());
    {
        let mut fetches = session
            .uid_fetch(&uid_set, fetch_query)
            .await
            .map_err(|err| FolioError::Protocol(format!("IMAP UID FETCH headers failed: {err}")))?;
        while let Some(fetch) = fetches
            .try_next()
            .await
            .map_err(|err| FolioError::Protocol(format!("IMAP FETCH stream error: {err}")))?
        {
            let uid = fetch.uid.unwrap_or(fetch.message);
            let raw = fetch.header().or_else(|| fetch.body()).unwrap_or_default();
            let flags = fetch.flags().map(|f| format!("{f:?}")).collect();
            let thread_id = None;
            let labels = fetch
                .gmail_labels()
                .map_or_default(|list| list.iter().map(ToString::to_string).collect());
            results.push(parse_message_summary(
                mailbox, uid, raw, flags, thread_id, labels, false,
            ));
        }
    }

    // Preserve newest-first UID ordering.
    results.sort_by_key(|m| std::cmp::Reverse(m.uid));
    let _ = session.logout().await;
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
    let supports_gmail = has_gmail_extensions(&mut session).await;

    session
        .examine(mailbox)
        .await
        .map_err(|err| FolioError::Protocol(format!("IMAP EXAMINE '{mailbox}' failed: {err}")))?;

    let fetch_query = if supports_gmail {
        "(UID FLAGS X-GM-MSGID X-GM-LABELS BODY.PEEK[])"
    } else {
        "(UID FLAGS BODY.PEEK[])"
    };

    let uid_str = uid.to_string();
    let detail = {
        let mut fetches = session
            .uid_fetch(&uid_str, fetch_query)
            .await
            .map_err(|err| FolioError::Protocol(format!("IMAP UID FETCH {uid} failed: {err}")))?;
        let fetch = fetches
            .try_next()
            .await
            .map_err(|err| FolioError::Protocol(format!("IMAP FETCH stream error: {err}")))?
            .ok_or_else(|| {
                FolioError::InvalidArgument(format!("message UID {uid} not found in '{mailbox}'"))
            })?;

        let raw = fetch.body().unwrap_or_default();
        let flags = fetch.flags().map(|f| format!("{f:?}")).collect();
        let thread_id = None;
        let labels = fetch
            .gmail_labels()
            .map_or_default(|list| list.iter().map(ToString::to_string).collect());
        parse_message_detail(mailbox, uid, raw, flags, thread_id, labels, max_body_chars)
    };

    let _ = session.logout().await;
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
    let cleaned_id = thread_id.trim();
    if cleaned_id.is_empty() || !cleaned_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(FolioError::InvalidArgument(
            "thread_id must be a numeric Gmail thread ID (X-GM-THRID)".into(),
        ));
    }

    let mut session = connect_and_authenticate(endpoint, default_root_store()).await?;
    if !has_gmail_extensions(&mut session).await {
        let _ = session.logout().await;
        return Err(FolioError::Protocol(
            "server does not advertise Gmail X-GM-EXT-1 threading; use read_message by UID".into(),
        ));
    }

    session
        .examine(mailbox)
        .await
        .map_err(|err| FolioError::Protocol(format!("IMAP EXAMINE '{mailbox}' failed: {err}")))?;

    let criteria = format!("X-GM-THRID {cleaned_id}");
    let mut uids: Vec<u32> = session
        .uid_search(&criteria)
        .await
        .map_err(|err| FolioError::Protocol(format!("IMAP thread search failed: {err}")))?
        .into_iter()
        .collect();
    uids.sort_unstable();
    if uids.len() > limit {
        let start = uids.len() - limit;
        uids = uids[start..].to_vec();
    }

    if uids.is_empty() {
        let _ = session.logout().await;
        return Ok(Vec::new());
    }

    let uid_set = join_uid_set(&uids);
    let mut messages = Vec::with_capacity(uids.len());
    {
        let mut fetches = session
            .uid_fetch(&uid_set, "(UID FLAGS X-GM-MSGID X-GM-LABELS BODY.PEEK[])")
            .await
            .map_err(|err| FolioError::Protocol(format!("IMAP thread FETCH failed: {err}")))?;
        while let Some(fetch) = fetches
            .try_next()
            .await
            .map_err(|err| FolioError::Protocol(format!("IMAP FETCH stream error: {err}")))?
        {
            let uid = fetch.uid.unwrap_or(fetch.message);
            let raw = fetch.body().unwrap_or_default();
            let flags = fetch.flags().map(|f| format!("{f:?}")).collect();
            let thrid = Some(cleaned_id.to_string());
            let labels = fetch
                .gmail_labels()
                .map_or_default(|list| list.iter().map(ToString::to_string).collect());
            messages.push(parse_message_detail(
                mailbox,
                uid,
                raw,
                flags,
                thrid,
                labels,
                max_body_chars,
            ));
        }
    }

    messages.sort_by_key(|m| m.summary.uid);
    let _ = session.logout().await;
    Ok(messages)
}

fn default_root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

async fn connect_and_authenticate(
    endpoint: &ImapEndpoint,
    roots: RootCertStore,
) -> Result<TlsImapSession> {
    if !endpoint.use_tls {
        return Err(FolioError::Protocol(
            "refusing unencrypted plaintext IMAP connection; TLS (port 993) is required".into(),
        ));
    }

    let addr = format!("{}:{}", endpoint.host, endpoint.port);
    let tcp = TcpStream::connect(&addr)
        .await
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

    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|err| FolioError::Protocol(format!("IMAP TLS handshake failed: {err}")))?;

    let mut client = async_imap::Client::new(tls_stream);
    let _greeting = client
        .read_response()
        .await
        .map_err(|err| FolioError::Protocol(format!("IMAP server greeting failed: {err}")))?;

    match &endpoint.auth {
        AuthMethod::OAuth2Bearer {
            username,
            access_token,
        } => {
            let authenticator = XOAuth2Authenticator {
                payload: format_xoauth2_payload(username, access_token.expose()),
            };
            client
                .authenticate("XOAUTH2", authenticator)
                .await
                .map_err(|(err, _)| {
                    FolioError::Protocol(format!("IMAP XOAUTH2 authentication failed: {err}"))
                })
        }
        AuthMethod::Password { username, password } => client
            .login(username, password.expose())
            .await
            .map_err(|(err, _)| {
                FolioError::Protocol(format!("IMAP LOGIN authentication failed: {err}"))
            }),
    }
}

async fn has_gmail_extensions(session: &mut TlsImapSession) -> bool {
    session
        .capabilities()
        .await
        .is_ok_and(|caps| caps.has_str("X-GM-EXT-1"))
}

fn join_uid_set(uids: &[u32]) -> String {
    uids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}
