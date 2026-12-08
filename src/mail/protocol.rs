//! Tagged IMAP command execution, capability negotiation, and literal search framing.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::Write as _;

use imap_proto::{Capability, MailboxDatum, Outcome, RequestId, Response, Status};
use tokio::time::Instant;

use crate::error::{FolioError, Result};
use crate::mail::mime::{
    ImapSearchCommand, MAX_HEADER_FIELD_CHARS, imap_quote, sanitize_metadata_list,
};
use crate::mail::mutf7::{decode_mutf7, encode_mutf7};
use crate::mail::transport::{
    MAX_IMAP_ERROR_DETAIL_CHARS, MAX_IMAP_FETCH_FRAMES, MAX_IMAP_LIST_MAILBOXES, TlsImapSession,
    imap_timeout_at, protocol_err,
};
use crate::model::MailboxSummary;
use crate::sanitize::sanitize_single_line;

const LITERAL_MINUS_MAX_BYTES: usize = 4096;
const MAX_MAILBOX_DELIMITER_CHARS: usize = 16;
const MAX_MAILBOX_ATTRIBUTES: usize = 32;
const MAX_MAILBOX_ATTR_CHARS: usize = 128;

/// Negotiated post-authentication IMAP server capabilities.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ImapCapabilities {
    pub gmail_ext: bool,
    pub enable: bool,
    pub utf8_accept: bool,
    pub literal_plus: bool,
    pub literal_minus: bool,
    pub utf8_enabled: bool,
}

/// Validates a caller-provided mailbox name against empty strings and control characters.
pub(crate) fn validate_mailbox_name(mailbox: &str) -> Result<()> {
    if mailbox.is_empty() {
        return Err(FolioError::InvalidArgument(
            "mailbox name must not be empty".into(),
        ));
    }
    if mailbox.chars().any(char::is_control) {
        return Err(FolioError::InvalidArgument(
            "mailbox name must not contain control characters".into(),
        ));
    }
    Ok(())
}

/// Queries server capabilities via `CAPABILITY`, enforcing a matching tagged `OK`.
pub(crate) async fn query_capabilities(
    session: &mut TlsImapSession,
    deadline: Instant,
) -> Result<ImapCapabilities> {
    let cmd_tag = imap_timeout_at("CAPABILITY", deadline, session.run_command("CAPABILITY"))
        .await?
        .map_err(|err| protocol_err("IMAP CAPABILITY", err))?;

    let mut caps = ImapCapabilities::default();
    let mut saw_caps = false;
    let mut frames = 0usize;

    loop {
        let Some(resp) = imap_timeout_at("CAPABILITY", deadline, session.read_response())
            .await?
            .map_err(|err| protocol_err("IMAP CAPABILITY", err))?
        else {
            return Err(FolioError::Protocol(
                "IMAP CAPABILITY failed: unexpected EOF".into(),
            ));
        };

        frames += 1;
        if frames > MAX_IMAP_FETCH_FRAMES {
            return Err(FolioError::Protocol(
                "IMAP CAPABILITY failed: exceeded maximum response frame count".into(),
            ));
        }

        match resp.parsed() {
            Response::Capabilities(list) => {
                saw_caps = true;
                for cap in list {
                    if let Capability::Atom(atom) = cap {
                        record_capability(&mut caps, atom);
                    }
                }
            }
            Response::Done {
                tag,
                status,
                outcome,
            } if tag == &cmd_tag => {
                check_done_status("IMAP CAPABILITY", status, outcome)?;
                break;
            }
            _ => {}
        }
    }

    if !saw_caps {
        return Err(FolioError::Protocol(
            "IMAP CAPABILITY failed: server returned no capabilities".into(),
        ));
    }
    Ok(caps)
}

fn record_capability(caps: &mut ImapCapabilities, atom: &str) {
    if atom.eq_ignore_ascii_case("X-GM-EXT-1") {
        caps.gmail_ext = true;
    } else if atom.eq_ignore_ascii_case("ENABLE") {
        caps.enable = true;
    } else if atom.eq_ignore_ascii_case("UTF8=ACCEPT") {
        caps.utf8_accept = true;
    } else if atom.eq_ignore_ascii_case("LITERAL+") {
        caps.literal_plus = true;
    } else if atom.eq_ignore_ascii_case("LITERAL-") {
        caps.literal_minus = true;
    }
}

/// Enables RFC 6855 `UTF8=ACCEPT` when both `ENABLE` and `UTF8=ACCEPT` are advertised.
pub(crate) async fn enable_utf8_if_supported(
    session: &mut TlsImapSession,
    caps: &mut ImapCapabilities,
    deadline: Instant,
) -> Result<()> {
    if !(caps.enable && caps.utf8_accept) {
        return Ok(());
    }

    let cmd_tag = imap_timeout_at(
        "ENABLE UTF8=ACCEPT",
        deadline,
        session.run_command("ENABLE UTF8=ACCEPT"),
    )
    .await?
    .map_err(|err| protocol_err("IMAP ENABLE UTF8=ACCEPT", err))?;

    let mut enabled_utf8 = false;
    let mut frames = 0usize;

    loop {
        let Some(resp) = imap_timeout_at("ENABLE UTF8=ACCEPT", deadline, session.read_response())
            .await?
            .map_err(|err| protocol_err("IMAP ENABLE UTF8=ACCEPT", err))?
        else {
            return Err(FolioError::Protocol(
                "IMAP ENABLE UTF8=ACCEPT failed: unexpected EOF".into(),
            ));
        };

        frames += 1;
        if frames > MAX_IMAP_FETCH_FRAMES {
            return Err(FolioError::Protocol(
                "IMAP ENABLE UTF8=ACCEPT exceeded maximum response frame count".into(),
            ));
        }

        match resp.parsed() {
            Response::Capabilities(list) => {
                if list.iter().any(
                    |c| matches!(c, Capability::Atom(a) if a.eq_ignore_ascii_case("UTF8=ACCEPT")),
                ) {
                    enabled_utf8 = true;
                }
            }
            Response::Done { tag, status, .. } if tag == &cmd_tag => {
                if *status == Status::Ok && enabled_utf8 {
                    caps.utf8_enabled = true;
                }
                break;
            }
            _ => {}
        }
    }

    Ok(())
}

/// Opens a mailbox strictly read-only via `EXAMINE` and verifies a tagged `OK`.
///
/// Uses RFC 3501 §5.1.3 Modified UTF-7 when `utf8_enabled` is false, and direct UTF-8
/// quoting per RFC 6855 §3 when `UTF8=ACCEPT` has been enabled.
pub(crate) async fn imap_examine(
    session: &mut TlsImapSession,
    mailbox: &str,
    utf8_enabled: bool,
    deadline: Instant,
) -> Result<()> {
    validate_mailbox_name(mailbox)?;

    let wire_mailbox: Cow<'_, str> = if utf8_enabled {
        Cow::Borrowed(mailbox)
    } else {
        Cow::Owned(encode_mutf7(mailbox))
    };

    let ctx = format!("IMAP EXAMINE '{mailbox}'");
    let cmd = format!("EXAMINE {}", imap_quote(&wire_mailbox));
    let cmd_tag = imap_timeout_at("EXAMINE", deadline, session.run_command(&cmd))
        .await?
        .map_err(|err| protocol_err(&ctx, err))?;

    let mut frames = 0usize;
    loop {
        let Some(resp) = imap_timeout_at("EXAMINE", deadline, session.read_response())
            .await?
            .map_err(|err| protocol_err(&ctx, err))?
        else {
            return Err(protocol_err(&ctx, "unexpected EOF"));
        };

        frames += 1;
        if frames > MAX_IMAP_FETCH_FRAMES {
            return Err(protocol_err(&ctx, "exceeded maximum response frame count"));
        }

        if let Response::Done {
            tag,
            status,
            outcome,
        } = resp.parsed()
            && tag == &cmd_tag
        {
            check_done_status(&ctx, status, outcome)?;
            return Ok(());
        }
    }
}

/// Lists all visible mailboxes via `LIST "" "*"`, decoding Modified UTF-7 when `!utf8_enabled`
/// and sanitizing/bounding all untrusted server metadata.
pub(crate) async fn imap_list_mailboxes(
    session: &mut TlsImapSession,
    utf8_enabled: bool,
    deadline: Instant,
) -> Result<Vec<MailboxSummary>> {
    let cmd_tag = imap_timeout_at("LIST", deadline, session.run_command(r#"LIST "" "*""#))
        .await?
        .map_err(|err| protocol_err("IMAP LIST", err))?;

    let max_frames = MAX_IMAP_LIST_MAILBOXES.saturating_mul(2);
    let mut mailboxes = Vec::new();
    let mut frames = 0usize;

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
                if mailboxes.len() >= MAX_IMAP_LIST_MAILBOXES {
                    return Err(FolioError::Protocol(
                        "IMAP LIST exceeded maximum mailbox count".into(),
                    ));
                }
                let decoded_name: Cow<'_, str> = if utf8_enabled {
                    Cow::Borrowed(data.name.as_ref())
                } else {
                    decode_mutf7(data.name.as_ref())
                        .map_or(Cow::Borrowed(data.name.as_ref()), Cow::Owned)
                };
                let name = sanitize_single_line(&decoded_name, MAX_HEADER_FIELD_CHARS);
                if name.is_empty() {
                    continue;
                }
                let delimiter = data
                    .delimiter
                    .as_deref()
                    .map(|d| sanitize_single_line(d, MAX_MAILBOX_DELIMITER_CHARS))
                    .filter(|d| !d.is_empty());
                let raw_attrs: Vec<String> = data
                    .name_attributes
                    .iter()
                    .take(MAX_MAILBOX_ATTRIBUTES.saturating_mul(2))
                    .map(|attr| format!("{attr:?}"))
                    .collect();
                let attributes = sanitize_metadata_list(
                    raw_attrs,
                    MAX_MAILBOX_ATTRIBUTES,
                    MAX_MAILBOX_ATTR_CHARS,
                );
                mailboxes.push(MailboxSummary {
                    name,
                    delimiter,
                    attributes,
                });
            }
            Response::Done {
                tag,
                status,
                outcome,
            } if tag == &cmd_tag => {
                check_done_status("IMAP LIST", status, outcome)?;
                return Ok(mailboxes);
            }
            _ => {}
        }
    }
}

/// Executes `UID SEARCH` (with RFC 3501 / RFC 7888 literal support for non-ASCII terms)
/// and verifies a matching tagged `OK`.
pub(crate) async fn imap_uid_search(
    session: &mut TlsImapSession,
    cmd: &ImapSearchCommand,
    caps: ImapCapabilities,
    deadline: Instant,
) -> Result<Vec<u32>> {
    let cmd_tag = send_uid_search_command(session, cmd, caps, deadline).await?;
    let mut uids = BTreeSet::new();
    let mut frames = 0usize;

    loop {
        let Some(resp) = imap_timeout_at("UID SEARCH", deadline, session.read_response())
            .await?
            .map_err(|err| protocol_err("IMAP UID SEARCH", err))?
        else {
            return Err(FolioError::Protocol(
                "IMAP UID SEARCH failed: unexpected EOF".into(),
            ));
        };

        frames += 1;
        if frames > MAX_IMAP_FETCH_FRAMES {
            return Err(FolioError::Protocol(
                "IMAP UID SEARCH exceeded maximum response frame count".into(),
            ));
        }

        match resp.parsed() {
            Response::MailboxData(MailboxDatum::Search(ids)) => {
                uids.extend(ids.iter().copied());
            }
            Response::Done {
                tag,
                status,
                outcome,
            } if tag == &cmd_tag => {
                check_done_status("IMAP UID SEARCH", status, outcome)?;
                return Ok(uids.into_iter().collect());
            }
            _ => {}
        }
    }
}

async fn send_uid_search_command(
    session: &mut TlsImapSession,
    cmd: &ImapSearchCommand,
    caps: ImapCapabilities,
    deadline: Instant,
) -> Result<RequestId> {
    if cmd.literals.is_empty() {
        let line = format!("UID SEARCH {}", cmd.head);
        return imap_timeout_at("UID SEARCH", deadline, session.run_command(&line))
            .await?
            .map_err(|err| protocol_err("IMAP UID SEARCH", err));
    }

    let can_use_non_sync = caps.literal_plus
        || (caps.literal_minus
            && cmd
                .literals
                .iter()
                .all(|(lit, _)| lit.len() <= LITERAL_MINUS_MAX_BYTES));

    if can_use_non_sync {
        let mut full = format!("UID SEARCH {}", cmd.head);
        for (lit, tail) in &cmd.literals {
            let _ = write!(full, "{{{}+}}\r\n{lit}{tail}", lit.len());
        }
        return imap_timeout_at("UID SEARCH", deadline, session.run_command(&full))
            .await?
            .map_err(|err| protocol_err("IMAP UID SEARCH", err));
    }

    // Standard RFC 3501 synchronizing literals: wait for `+ ` continuation before each literal.
    let first_len = cmd.literals[0].0.len();
    let first_line = format!("UID SEARCH {}{{{first_len}}}", cmd.head);
    let cmd_tag = imap_timeout_at("UID SEARCH", deadline, session.run_command(&first_line))
        .await?
        .map_err(|err| protocol_err("IMAP UID SEARCH", err))?;

    for (idx, (lit, tail)) in cmd.literals.iter().enumerate() {
        wait_for_continuation(session, &cmd_tag, deadline).await?;
        let chunk = if let Some((next_lit, _)) = cmd.literals.get(idx + 1) {
            format!("{lit}{tail}{{{}}}", next_lit.len())
        } else {
            format!("{lit}{tail}")
        };
        imap_timeout_at(
            "UID SEARCH literal",
            deadline,
            session.run_command_untagged(&chunk),
        )
        .await?
        .map_err(|err| protocol_err("IMAP UID SEARCH", err))?;
    }

    Ok(cmd_tag)
}

async fn wait_for_continuation(
    session: &mut TlsImapSession,
    cmd_tag: &RequestId,
    deadline: Instant,
) -> Result<()> {
    let mut frames = 0usize;
    loop {
        let Some(resp) =
            imap_timeout_at("UID SEARCH continuation", deadline, session.read_response())
                .await?
                .map_err(|err| protocol_err("IMAP UID SEARCH", err))?
        else {
            return Err(FolioError::Protocol(
                "IMAP UID SEARCH failed: unexpected EOF awaiting literal continuation".into(),
            ));
        };

        frames += 1;
        if frames > MAX_IMAP_FETCH_FRAMES {
            return Err(FolioError::Protocol(
                "IMAP UID SEARCH exceeded maximum frames awaiting literal continuation".into(),
            ));
        }

        match resp.parsed() {
            Response::Continue(_) => return Ok(()),
            Response::Done {
                tag,
                status,
                outcome,
            } if tag == cmd_tag => {
                check_done_status("IMAP UID SEARCH", status, outcome)?;
                return Err(FolioError::Protocol(
                    "IMAP UID SEARCH completed before literal was sent".into(),
                ));
            }
            _ => {}
        }
    }
}

pub(crate) fn check_done_status(
    context: &str,
    status: &Status,
    outcome: &Outcome<'_>,
) -> Result<()> {
    let safe_context = sanitize_single_line(context, MAX_IMAP_ERROR_DETAIL_CHARS);
    match status {
        Status::Ok => Ok(()),
        Status::No => {
            let info = sanitize_outcome_info(outcome.information.as_deref());
            Err(FolioError::Protocol(format!(
                "{safe_context} failed: server returned NO ({info})"
            )))
        }
        Status::Bad => {
            let info = sanitize_outcome_info(outcome.information.as_deref());
            Err(FolioError::Protocol(format!(
                "{safe_context} failed: server returned BAD ({info})"
            )))
        }
        other => Err(protocol_err(
            context,
            format_args!("unexpected status {other:?}"),
        )),
    }
}

fn sanitize_outcome_info(raw: Option<&str>) -> String {
    raw.map(|s| sanitize_single_line(s, MAX_IMAP_ERROR_DETAIL_CHARS))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "no details".to_string())
}
