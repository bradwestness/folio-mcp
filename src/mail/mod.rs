//! Read-only IMAP client (`async-imap` + `rustls` + `XOAUTH2` / `LOGIN`).
//!
//! Strictly uses `EXAMINE` (read-only mailbox selection) and `BODY.PEEK[...]` so
//! inspecting email never marks messages read, moves mail, or expunges anything.

mod fetch;
mod frame_data;
mod frame_guard;
mod frame_utf8;
pub mod mime;
mod mutf7;
mod protocol;
mod search;
pub mod smtp;
mod stream;
mod transport;
pub mod write;

use std::collections::BTreeSet;

use rustls::RootCertStore;
use tokio::time::Instant;

use crate::config::HARD_MAX_RESULTS;
use crate::error::{FolioError, Result};
use crate::mail::fetch::{FetchSection, imap_uid_fetch};
use crate::mail::mime::{
    ImapSearchCommand, MailSearchQuery, build_imap_search_command, build_imap_search_criteria,
    parse_message_detail, parse_message_summary,
};
use crate::mail::protocol::{
    enable_utf8_if_supported, imap_examine, imap_list_mailboxes, imap_uid_search,
    query_capabilities, validate_mailbox_name,
};
pub(crate) use crate::mail::transport::{
    IMAP_OPERATION_TIMEOUT, IMAP_TIMEOUT, MAX_IMAP_DEFAULT_READ_BYTES, MAX_IMAP_FETCH_FRAMES,
    MAX_IMAP_LIST_MAILBOXES, MAX_IMAP_READ_MESSAGE_BYTES, MAX_IMAP_SEARCH_READ_BYTES,
    MAX_IMAP_THREAD_READ_BYTES, TlsImapSession, connect_and_authenticate,
    connect_and_authenticate_with_budget, default_root_store, imap_timeout, logout_with_timeout,
};
use crate::model::{ImapEndpoint, MailboxSummary, MessageDetail, MessageSummary};

const MAX_IMAP_HEADER_BYTES: usize = 64 * 1024;
const MAX_IMAP_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_IMAP_THREAD_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_IMAP_THREAD_MESSAGES: usize = 50;
const MAX_IMAP_SEARCH_RESULTS: usize = HARD_MAX_RESULTS;

/// Lists all mailboxes/folders visible on the IMAP account.
pub async fn list_mailboxes(endpoint: &ImapEndpoint) -> Result<Vec<MailboxSummary>> {
    list_mailboxes_with_roots(endpoint, default_root_store()).await
}

/// Lists mailboxes using a custom TLS [`RootCertStore`] (enables offline loopback TLS tests).
pub async fn list_mailboxes_with_roots(
    endpoint: &ImapEndpoint,
    roots: RootCertStore,
) -> Result<Vec<MailboxSummary>> {
    let mut session =
        connect_and_authenticate_with_budget(endpoint, roots, MAX_IMAP_DEFAULT_READ_BYTES).await?;
    let deadline = Instant::now() + IMAP_OPERATION_TIMEOUT;
    let mut caps = query_capabilities(&mut session, deadline).await?;
    enable_utf8_if_supported(&mut session, &mut caps, deadline).await?;
    let mailboxes = imap_list_mailboxes(&mut session, caps.utf8_enabled, deadline).await?;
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
    let mailbox = params.mailbox.as_deref().unwrap_or("INBOX");
    validate_mailbox_name(mailbox)?;
    // Validate search inputs (e.g. YYYY-MM-DD calendar dates) before opening a connection.
    let _ = build_imap_search_criteria(params, false)?;
    let effective_limit = limit.min(MAX_IMAP_SEARCH_RESULTS);
    if effective_limit == 0 {
        return Ok(Vec::new());
    }

    let mut session =
        connect_and_authenticate_with_budget(endpoint, roots, MAX_IMAP_SEARCH_READ_BYTES).await?;
    let deadline = Instant::now() + IMAP_OPERATION_TIMEOUT;
    let mut caps = query_capabilities(&mut session, deadline).await?;
    enable_utf8_if_supported(&mut session, &mut caps, deadline).await?;

    imap_examine(&mut session, mailbox, caps.utf8_enabled, deadline).await?;

    let search_cmd = build_imap_search_command(params, caps.gmail_ext, caps.utf8_enabled)?;
    let mut uids = imap_uid_search(&mut session, &search_cmd, caps, deadline).await?;
    uids.sort_unstable_by(|a, b| b.cmp(a));
    uids.truncate(effective_limit);

    if uids.is_empty() {
        logout_with_timeout(&mut session).await;
        return Ok(Vec::new());
    }

    let uid_set = join_uid_set(&uids);
    let fetch_query = if caps.gmail_ext {
        format!(
            "(UID FLAGS X-GM-THRID X-GM-LABELS BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)]<0.{MAX_IMAP_HEADER_BYTES}>)"
        )
    } else {
        format!(
            "(UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)]<0.{MAX_IMAP_HEADER_BYTES}>)"
        )
    };

    let requested_uids: BTreeSet<u32> = uids.iter().copied().collect();
    let fetched = imap_uid_fetch(
        &mut session,
        &uid_set,
        &fetch_query,
        &requested_uids,
        FetchSection::HeaderOrBody,
        MAX_IMAP_HEADER_BYTES,
        deadline,
    )
    .await?;

    let mut results = Vec::with_capacity(fetched.len());
    for (uid, msg) in fetched {
        let Some(raw) = msg.raw else {
            continue;
        };
        results.push(parse_message_summary(
            mailbox,
            uid,
            &raw,
            msg.flags,
            msg.thread_id,
            msg.labels,
            false,
        ));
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
    validate_mailbox_name(mailbox)?;
    let mut session =
        connect_and_authenticate_with_budget(endpoint, roots, MAX_IMAP_READ_MESSAGE_BYTES).await?;
    let deadline = Instant::now() + IMAP_OPERATION_TIMEOUT;
    let mut caps = query_capabilities(&mut session, deadline).await?;
    enable_utf8_if_supported(&mut session, &mut caps, deadline).await?;

    imap_examine(&mut session, mailbox, caps.utf8_enabled, deadline).await?;

    let fetch_query = if caps.gmail_ext {
        format!("(UID FLAGS X-GM-THRID X-GM-LABELS BODY.PEEK[]<0.{MAX_IMAP_MESSAGE_BYTES}>)")
    } else {
        format!("(UID FLAGS BODY.PEEK[]<0.{MAX_IMAP_MESSAGE_BYTES}>)")
    };

    let uid_str = uid.to_string();
    let requested_uids = BTreeSet::from([uid]);
    let mut fetched = imap_uid_fetch(
        &mut session,
        &uid_str,
        &fetch_query,
        &requested_uids,
        FetchSection::FullBody,
        MAX_IMAP_MESSAGE_BYTES,
        deadline,
    )
    .await?;

    let Some(msg) = fetched.remove(&uid) else {
        logout_with_timeout(&mut session).await;
        return Err(FolioError::InvalidArgument(format!(
            "message UID {uid} not found in '{mailbox}'"
        )));
    };
    let Some(raw) = msg.raw else {
        logout_with_timeout(&mut session).await;
        return Err(FolioError::InvalidArgument(format!(
            "message UID {uid} not found in '{mailbox}'"
        )));
    };

    let detail = parse_message_detail(
        mailbox,
        uid,
        &raw,
        msg.flags,
        msg.thread_id,
        msg.labels,
        max_body_chars,
    );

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
    validate_mailbox_name(mailbox)?;
    let cleaned_id = thread_id.trim();
    if cleaned_id.is_empty() || !cleaned_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(FolioError::InvalidArgument(
            "thread_id must be a numeric Gmail thread ID (X-GM-THRID)".into(),
        ));
    }

    let mut session =
        connect_and_authenticate_with_budget(endpoint, roots, MAX_IMAP_THREAD_READ_BYTES).await?;
    let deadline = Instant::now() + IMAP_OPERATION_TIMEOUT;
    let mut caps = query_capabilities(&mut session, deadline).await?;
    if !caps.gmail_ext {
        logout_with_timeout(&mut session).await;
        return Err(FolioError::Protocol(
            "server does not advertise Gmail X-GM-EXT-1 threading; use read_message by UID".into(),
        ));
    }
    enable_utf8_if_supported(&mut session, &mut caps, deadline).await?;

    imap_examine(&mut session, mailbox, caps.utf8_enabled, deadline).await?;

    let search_cmd = ImapSearchCommand {
        charset_utf8: false,
        head: format!("X-GM-THRID {cleaned_id}"),
        literals: Vec::new(),
    };
    let mut uids = imap_uid_search(&mut session, &search_cmd, caps, deadline).await?;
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
    let uid_set = join_uid_set(&uids);
    let fetch_query = format!(
        "(UID FLAGS X-GM-THRID X-GM-LABELS BODY.PEEK[]<0.{MAX_IMAP_THREAD_MESSAGE_BYTES}>)"
    );
    let fetched = imap_uid_fetch(
        &mut session,
        &uid_set,
        &fetch_query,
        &requested_uids,
        FetchSection::FullBody,
        MAX_IMAP_THREAD_MESSAGE_BYTES,
        deadline,
    )
    .await?;

    let mut messages = Vec::with_capacity(fetched.len());
    for (uid, msg) in fetched {
        let Some(raw) = msg.raw else {
            continue;
        };
        let tid = msg.thread_id.or_else(|| Some(cleaned_id.to_string()));
        messages.push(parse_message_detail(
            mailbox,
            uid,
            &raw,
            msg.flags,
            tid,
            msg.labels,
            max_body_chars,
        ));
    }

    messages.sort_by_key(|m| m.summary.uid);
    logout_with_timeout(&mut session).await;
    Ok(messages)
}

pub(crate) async fn has_gmail_extensions(session: &mut TlsImapSession) -> Result<bool> {
    let deadline = Instant::now() + IMAP_TIMEOUT;
    let caps = query_capabilities(session, deadline).await?;
    Ok(caps.gmail_ext)
}

fn join_uid_set(uids: &[u32]) -> String {
    uids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}
