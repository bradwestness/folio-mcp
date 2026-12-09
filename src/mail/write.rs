//! Opt-in IMAP write operations: saving drafts (`APPEND`) and reversible mail triage
//! (`mark_read`, `mark_unread`, `star`, `unstar`, `archive`, `add_label`).

use std::borrow::Cow;

use imap_proto::{MailboxDatum, NameAttribute, Response};
use rustls::RootCertStore;
use tokio::time::Instant;

use crate::error::{FolioError, Result};
pub use crate::mail::compose::{
    MAX_OUTBOUND_BODY_BYTES, OutboundEmail, build_rfc5322_message, sanitize_header_value,
    validate_email_address,
};
use crate::mail::mime::{MAX_HEADER_FIELD_CHARS, imap_quote};
use crate::mail::mutf7::{decode_mutf7, encode_mutf7};
use crate::mail::protocol::{
    ImapCapabilities, check_done_status, enable_utf8_if_supported, query_capabilities,
    validate_mailbox_name,
};
use crate::mail::transport::{
    IMAP_OPERATION_TIMEOUT, MAX_IMAP_FETCH_FRAMES, MAX_IMAP_LIST_MAILBOXES, TlsImapSession,
    connect_and_authenticate, default_root_store, imap_timeout_at, logout_with_timeout,
    protocol_err,
};
use crate::model::ImapEndpoint;
use crate::sanitize::sanitize_single_line;

/// Reversible mail triage actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailTriageAction {
    /// Add `\Seen` flag.
    MarkRead,
    /// Remove `\Seen` flag.
    MarkUnread,
    /// Add `\Flagged` flag.
    Star,
    /// Remove `\Flagged` flag.
    Unstar,
    /// Archive message (remove from INBOX while preserving custom labels on Gmail).
    ///
    /// When `mark_read` is `true`, sets `\Seen` before archiving.
    Archive {
        /// Whether to mark the message as read (`\Seen`) before archiving.
        mark_read: bool,
    },
    /// Apply a Gmail label (`X-GM-LABELS`) or copy to a folder.
    AddLabel(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecialMailboxKind {
    Drafts,
    Archive,
    AllMail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiscoveredMailbox {
    display: String,
    wire: String,
}

fn wire_mailbox_name(name: &str, utf8_enabled: bool) -> Cow<'_, str> {
    if utf8_enabled {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(encode_mutf7(name))
    }
}

/// Appends a new draft message to the account's Drafts mailbox (`\Draft \Seen`).
pub async fn create_draft(
    endpoint: &ImapEndpoint,
    email: &OutboundEmail,
    drafts_mailbox: Option<&str>,
) -> Result<(String, String)> {
    create_draft_with_roots(endpoint, email, drafts_mailbox, default_root_store()).await
}

/// Appends a draft using a custom TLS [`RootCertStore`] (enables offline loopback TLS tests).
pub async fn create_draft_with_roots(
    endpoint: &ImapEndpoint,
    email: &OutboundEmail,
    drafts_mailbox: Option<&str>,
    roots: RootCertStore,
) -> Result<(String, String)> {
    let explicit_drafts = match drafts_mailbox.map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => {
            validate_mailbox_name(explicit)?;
            Some(explicit.to_string())
        }
        None => None,
    };
    let (message_id, bytes) = build_rfc5322_message(email)?;
    let mut session = connect_and_authenticate(endpoint, roots).await?;
    let deadline = Instant::now() + IMAP_OPERATION_TIMEOUT;
    let mut caps = query_capabilities(&mut session, deadline).await?;
    enable_utf8_if_supported(&mut session, &mut caps, deadline).await?;

    let target = match explicit_drafts {
        Some(display) => {
            let wire = wire_mailbox_name(&display, caps.utf8_enabled).into_owned();
            DiscoveredMailbox { display, wire }
        }
        None => discover_special_mailbox(
            &mut session,
            SpecialMailboxKind::Drafts,
            &["[Gmail]/Drafts", "[Google Mail]/Drafts", "Drafts"],
            caps.utf8_enabled,
            deadline,
        )
        .await?
        .unwrap_or_else(|| DiscoveredMailbox {
            display: "Drafts".to_string(),
            wire: "Drafts".to_string(),
        }),
    };

    let append_ctx = format!("IMAP APPEND to '{}'", target.display);
    imap_timeout_at(
        "APPEND",
        deadline,
        session.append(&target.wire, Some("(\\Draft \\Seen)"), None, &bytes),
    )
    .await?
    .map_err(|err| protocol_err(&append_ctx, err))?;

    logout_with_timeout(&mut session).await;
    Ok((target.display, message_id))
}

/// Applies a reversible triage action (`mark_read`, `mark_unread`, `star`, `unstar`, `archive`, `add_label`).
pub async fn triage_message(
    endpoint: &ImapEndpoint,
    mailbox: &str,
    uid: u32,
    action: &MailTriageAction,
) -> Result<String> {
    triage_message_with_roots(endpoint, mailbox, uid, action, default_root_store()).await
}

/// Applies a triage action using a custom TLS [`RootCertStore`].
pub async fn triage_message_with_roots(
    endpoint: &ImapEndpoint,
    mailbox: &str,
    uid: u32,
    action: &MailTriageAction,
    roots: RootCertStore,
) -> Result<String> {
    validate_mailbox_name(mailbox)?;
    if uid == 0 {
        return Err(FolioError::InvalidArgument(
            "IMAP UID must be greater than 0".into(),
        ));
    }
    if let MailTriageAction::AddLabel(label) = action {
        let trimmed = label.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(FolioError::InvalidArgument(
                "label must be non-empty and contain no control characters".into(),
            ));
        }
    }

    let mut session = connect_and_authenticate(endpoint, roots).await?;
    let deadline = Instant::now() + IMAP_OPERATION_TIMEOUT;
    let mut caps = query_capabilities(&mut session, deadline).await?;
    enable_utf8_if_supported(&mut session, &mut caps, deadline).await?;

    imap_select(&mut session, mailbox, caps.utf8_enabled, deadline).await?;

    let uid_str = uid.to_string();
    let description = match action {
        MailTriageAction::MarkRead => {
            run_uid_store(&mut session, &uid_str, "+FLAGS.SILENT (\\Seen)", deadline).await?;
            "marked as read".to_string()
        }
        MailTriageAction::MarkUnread => {
            run_uid_store(&mut session, &uid_str, "-FLAGS.SILENT (\\Seen)", deadline).await?;
            "marked as unread".to_string()
        }
        MailTriageAction::Star => {
            run_uid_store(
                &mut session,
                &uid_str,
                "+FLAGS.SILENT (\\Flagged)",
                deadline,
            )
            .await?;
            "starred".to_string()
        }
        MailTriageAction::Unstar => {
            run_uid_store(
                &mut session,
                &uid_str,
                "-FLAGS.SILENT (\\Flagged)",
                deadline,
            )
            .await?;
            "unstarred".to_string()
        }
        MailTriageAction::Archive { mark_read } => {
            archive_message(&mut session, mailbox, &uid_str, caps, *mark_read, deadline).await?
        }
        MailTriageAction::AddLabel(label) => {
            let trimmed = label.trim();
            let wire_label = wire_mailbox_name(trimmed, caps.utf8_enabled);
            if caps.gmail_ext {
                let query = format!("+X-GM-LABELS.SILENT ({})", imap_quote(&wire_label));
                run_uid_store(&mut session, &uid_str, &query, deadline).await?;
                format!("added Gmail label '{trimmed}'")
            } else {
                run_uid_copy(&mut session, &uid_str, &wire_label, deadline).await?;
                format!("copied to folder '{trimmed}'")
            }
        }
    };

    logout_with_timeout(&mut session).await;
    Ok(description)
}

async fn archive_message(
    session: &mut TlsImapSession,
    mailbox: &str,
    uid_str: &str,
    caps: ImapCapabilities,
    mark_read: bool,
    deadline: Instant,
) -> Result<String> {
    if caps.gmail_ext && !mailbox.eq_ignore_ascii_case("INBOX") {
        // On Gmail, `UID MOVE` from a custom label folder (e.g. "Newsletter") into
        // `[Gmail]/All Mail` removes that label rather than `\Inbox`. Strip only `\Inbox`
        // via `X-GM-LABELS` so all other labels stay intact.
        if mark_read {
            run_uid_store(session, uid_str, "+FLAGS.SILENT (\\Seen)", deadline).await?;
        }
        run_uid_store(session, uid_str, "-X-GM-LABELS.SILENT (\\Inbox)", deadline).await?;
        return Ok(if mark_read {
            "marked as read and archived (removed \\Inbox label)".to_string()
        } else {
            "archived (removed \\Inbox label)".to_string()
        });
    }

    // Discover the destination mailbox BEFORE mutating `\Seen` so a `LIST` error or
    // overflow aborts with zero server-side side effects.
    let dest = if caps.gmail_ext {
        discover_special_mailbox(
            session,
            SpecialMailboxKind::AllMail,
            &["[Gmail]/All Mail", "[Google Mail]/All Mail", "Archive"],
            caps.utf8_enabled,
            deadline,
        )
        .await?
    } else {
        discover_special_mailbox(
            session,
            SpecialMailboxKind::Archive,
            &["Archive", "[Gmail]/All Mail"],
            caps.utf8_enabled,
            deadline,
        )
        .await?
    }
    .filter(|mb| !mb.display.eq_ignore_ascii_case("INBOX"))
    .ok_or_else(|| {
        FolioError::Protocol(
            "could not find an Archive or [Gmail]/All Mail folder on this server".into(),
        )
    })?;

    // Mark read BEFORE `UID MOVE` while `uid_str` is still valid in the selected mailbox.
    if mark_read {
        run_uid_store(session, uid_str, "+FLAGS.SILENT (\\Seen)", deadline).await?;
    }

    if dest.display.eq_ignore_ascii_case(mailbox) {
        return Ok(if mark_read {
            format!("marked as read (already in '{}')", dest.display)
        } else {
            format!("already in '{}'", dest.display)
        });
    }

    run_uid_move(session, uid_str, &dest.wire, deadline).await?;

    Ok(if mark_read {
        format!("marked as read and archived to '{}'", dest.display)
    } else {
        format!("archived to '{}'", dest.display)
    })
}

async fn imap_select(
    session: &mut TlsImapSession,
    mailbox: &str,
    utf8_enabled: bool,
    deadline: Instant,
) -> Result<()> {
    let wire_mailbox = wire_mailbox_name(mailbox, utf8_enabled);
    let ctx = format!("IMAP SELECT '{mailbox}'");
    let cmd = format!("SELECT {}", imap_quote(&wire_mailbox));
    run_imap_command_expect_ok(session, "SELECT", &ctx, &cmd, deadline).await
}

async fn run_uid_store(
    session: &mut TlsImapSession,
    uid_set: &str,
    query: &str,
    deadline: Instant,
) -> Result<()> {
    let cmd = format!("UID STORE {uid_set} {query}");
    run_imap_command_expect_ok(session, "UID STORE", "IMAP UID STORE", &cmd, deadline).await
}

async fn run_uid_move(
    session: &mut TlsImapSession,
    uid_set: &str,
    wire_dest: &str,
    deadline: Instant,
) -> Result<()> {
    let cmd = format!("UID MOVE {uid_set} {}", imap_quote(wire_dest));
    run_imap_command_expect_ok(session, "UID MOVE", "IMAP UID MOVE", &cmd, deadline).await
}

async fn run_uid_copy(
    session: &mut TlsImapSession,
    uid_set: &str,
    wire_dest: &str,
    deadline: Instant,
) -> Result<()> {
    let cmd = format!("UID COPY {uid_set} {}", imap_quote(wire_dest));
    run_imap_command_expect_ok(session, "UID COPY", "IMAP UID COPY", &cmd, deadline).await
}

async fn run_imap_command_expect_ok(
    session: &mut TlsImapSession,
    stage: &str,
    ctx: &str,
    cmd: &str,
    deadline: Instant,
) -> Result<()> {
    let cmd_tag = imap_timeout_at(stage, deadline, session.run_command(cmd))
        .await?
        .map_err(|err| protocol_err(ctx, err))?;

    let mut frames = 0usize;
    loop {
        let Some(resp) = imap_timeout_at(stage, deadline, session.read_response())
            .await?
            .map_err(|err| protocol_err(ctx, err))?
        else {
            return Err(protocol_err(ctx, "unexpected EOF"));
        };

        frames += 1;
        if frames > MAX_IMAP_FETCH_FRAMES {
            return Err(protocol_err(ctx, "exceeded maximum response frame count"));
        }

        if let Response::Done {
            tag,
            status,
            outcome,
        } = resp.parsed()
            && tag == &cmd_tag
        {
            check_done_status(ctx, status, outcome)?;
            return Ok(());
        }
    }
}

fn matches_special_attr(attr: &NameAttribute<'_>, kind: SpecialMailboxKind) -> bool {
    match (kind, attr) {
        (SpecialMailboxKind::Drafts, NameAttribute::Drafts)
        | (SpecialMailboxKind::Archive, NameAttribute::Archive)
        | (SpecialMailboxKind::AllMail, NameAttribute::All) => true,
        (SpecialMailboxKind::Drafts, NameAttribute::Extension(ext)) => {
            ext.eq_ignore_ascii_case("\\Drafts")
        }
        (SpecialMailboxKind::Archive, NameAttribute::Extension(ext)) => {
            ext.eq_ignore_ascii_case("\\Archive")
        }
        (SpecialMailboxKind::AllMail, NameAttribute::Extension(ext)) => {
            ext.eq_ignore_ascii_case("\\All")
        }
        _ => false,
    }
}

async fn discover_special_mailbox(
    session: &mut TlsImapSession,
    kind: SpecialMailboxKind,
    fallback_names: &[&str],
    utf8_enabled: bool,
    deadline: Instant,
) -> Result<Option<DiscoveredMailbox>> {
    let cmd_tag = imap_timeout_at("LIST", deadline, session.run_command(r#"LIST "" "*""#))
        .await?
        .map_err(|err| protocol_err("IMAP LIST", err))?;

    let max_frames = MAX_IMAP_LIST_MAILBOXES.saturating_mul(2);
    let mut entries = Vec::new();
    let mut seen_entries = 0usize;
    let mut frames = 0usize;
    let mut attr_match: Option<DiscoveredMailbox> = None;

    loop {
        let Some(resp) = imap_timeout_at("LIST stream", deadline, session.read_response())
            .await?
            .map_err(|err| protocol_err("IMAP LIST stream", err))?
        else {
            return Err(FolioError::Protocol(
                "IMAP LIST failed: unexpected EOF".into(),
            ));
        };

        frames += 1;
        if frames > max_frames {
            return Err(FolioError::Protocol(
                "IMAP LIST exceeded maximum response frame count".into(),
            ));
        }

        match resp.parsed() {
            Response::MailboxData(MailboxDatum::List(data)) => {
                if seen_entries >= MAX_IMAP_LIST_MAILBOXES {
                    return Err(FolioError::Protocol(
                        "IMAP LIST exceeded maximum mailbox count".into(),
                    ));
                }
                seen_entries += 1;
                let wire = data.name.as_ref();
                if wire.is_empty() || wire.chars().any(char::is_control) {
                    continue;
                }
                let decoded: Cow<'_, str> = if utf8_enabled {
                    Cow::Borrowed(wire)
                } else {
                    decode_mutf7(wire).map_or(Cow::Borrowed(wire), Cow::Owned)
                };
                if decoded.is_empty() || decoded.chars().any(char::is_control) {
                    continue;
                }
                let is_no_select = data
                    .name_attributes
                    .iter()
                    .any(|attr| matches!(attr, NameAttribute::NoSelect));
                if is_no_select {
                    continue;
                }
                let display = sanitize_single_line(&decoded, MAX_HEADER_FIELD_CHARS);
                if display.is_empty() {
                    continue;
                }
                let entry = DiscoveredMailbox {
                    display,
                    wire: wire.to_string(),
                };
                if attr_match.is_none()
                    && data
                        .name_attributes
                        .iter()
                        .any(|attr| matches_special_attr(attr, kind))
                {
                    attr_match = Some(entry.clone());
                }
                entries.push(entry);
            }
            Response::Done {
                tag,
                status,
                outcome,
            } if tag == &cmd_tag => {
                check_done_status("IMAP LIST", status, outcome)?;
                break;
            }
            _ => {}
        }
    }

    if attr_match.is_some() {
        return Ok(attr_match);
    }
    for candidate in fallback_names {
        if let Some(found) = entries
            .iter()
            .find(|e| e.display.eq_ignore_ascii_case(candidate))
        {
            return Ok(Some(found.clone()));
        }
    }
    Ok(None)
}
