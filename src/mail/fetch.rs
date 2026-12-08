//! IMAP `UID FETCH` streaming and RFC 3501 split-frame attribute merging.

use std::collections::{BTreeMap, BTreeSet};

use async_imap::types::Flag;
use imap_proto::{AttributeValue, MessageSection, Response, SectionPath};
use tokio::time::Instant;

use crate::error::{FolioError, Result};
use crate::mail::protocol::check_done_status;
use crate::mail::transport::{
    MAX_IMAP_FETCH_FRAMES, TlsImapSession, imap_timeout_at, protocol_err,
};

const MAX_COLLECTED_FLAGS_OR_LABELS: usize = 128;

/// Which body/header section a `UID FETCH` command expects to capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FetchSection {
    HeaderOrBody,
    FullBody,
}

/// Merged per-UID attributes collected across one or more RFC 3501 `FETCH` frames.
#[derive(Debug, Default)]
pub(crate) struct FetchedMessage {
    pub flags: Vec<String>,
    pub labels: Vec<String>,
    pub thread_id: Option<String>,
    pub raw: Option<Vec<u8>>,
}

/// Executes `UID FETCH` and merges attributes per requested UID across split `FETCH` frames
/// until the matching tagged `OK` arrives.
pub(crate) async fn imap_uid_fetch(
    session: &mut TlsImapSession,
    uid_set: &str,
    fetch_query: &str,
    requested_uids: &BTreeSet<u32>,
    section: FetchSection,
    max_raw_bytes: usize,
    deadline: Instant,
) -> Result<BTreeMap<u32, FetchedMessage>> {
    let cmd = format!("UID FETCH {uid_set} {fetch_query}");
    let cmd_tag = imap_timeout_at("UID FETCH", deadline, session.run_command(&cmd))
        .await?
        .map_err(|err| protocol_err("IMAP UID FETCH", err))?;

    let mut collected: BTreeMap<u32, FetchedMessage> = BTreeMap::new();
    let mut frames = 0usize;

    loop {
        let Some(resp) = imap_timeout_at("FETCH stream", deadline, session.read_response())
            .await?
            .map_err(|err| protocol_err("IMAP FETCH stream", err))?
        else {
            return Err(FolioError::Protocol(
                "IMAP UID FETCH failed: unexpected EOF".into(),
            ));
        };

        frames += 1;
        if frames > MAX_IMAP_FETCH_FRAMES {
            return Err(FolioError::Protocol(
                "IMAP FETCH exceeded maximum response frame count".into(),
            ));
        }

        match resp.parsed() {
            Response::Fetch(_seq, attrs) => {
                let uid = attrs.iter().find_map(|attr| match attr {
                    AttributeValue::Uid(id) => Some(*id),
                    _ => None,
                });
                let Some(uid) = uid.filter(|id| requested_uids.contains(id)) else {
                    continue;
                };
                let entry = collected.entry(uid).or_default();
                merge_fetch_attributes(entry, attrs, section, max_raw_bytes);
            }
            Response::Done {
                tag,
                status,
                outcome,
            } if tag == &cmd_tag => {
                check_done_status("IMAP UID FETCH", status, outcome)?;
                return Ok(collected);
            }
            _ => {}
        }
    }
}

fn merge_fetch_attributes(
    entry: &mut FetchedMessage,
    attrs: &[AttributeValue<'_>],
    section: FetchSection,
    max_raw_bytes: usize,
) {
    for attr in attrs {
        match attr {
            AttributeValue::Flags(raw_flags) => {
                for raw in raw_flags {
                    if entry.flags.len() >= MAX_COLLECTED_FLAGS_OR_LABELS {
                        break;
                    }
                    let formatted = format!("{:?}", Flag::from(raw.as_ref()));
                    if !entry.flags.contains(&formatted) {
                        entry.flags.push(formatted);
                    }
                }
            }
            AttributeValue::GmailLabels(raw_labels) => {
                for raw in raw_labels {
                    if entry.labels.len() >= MAX_COLLECTED_FLAGS_OR_LABELS {
                        break;
                    }
                    let label = raw.to_string();
                    if !entry.labels.contains(&label) {
                        entry.labels.push(label);
                    }
                }
            }
            AttributeValue::GmailThrId(id) => {
                entry.thread_id = Some(id.to_string());
            }
            AttributeValue::BodySection {
                section: sec,
                index,
                data: Some(bytes),
            } if entry.raw.is_none() && index.is_none_or(|i| i == 0) => {
                let matches = match section {
                    FetchSection::HeaderOrBody => {
                        matches!(sec, Some(SectionPath::Full(MessageSection::Header)) | None)
                    }
                    FetchSection::FullBody => sec.is_none(),
                };
                if matches {
                    entry.raw = Some(bytes[..bytes.len().min(max_raw_bytes)].to_vec());
                }
            }
            AttributeValue::Rfc822Header(Some(bytes))
                if entry.raw.is_none() && section == FetchSection::HeaderOrBody =>
            {
                entry.raw = Some(bytes[..bytes.len().min(max_raw_bytes)].to_vec());
            }
            AttributeValue::Rfc822(Some(bytes)) if entry.raw.is_none() => {
                entry.raw = Some(bytes[..bytes.len().min(max_raw_bytes)].to_vec());
            }
            _ => {}
        }
    }
}
