//! Pure MIME parsing, XOAUTH2 formatting, and IMAP search query re-exports.

use mail_parser::{AddressList, Message, MessageParser, PartKind};

pub use crate::mail::search::{
    ImapSearchCommand, MailSearchQuery, build_imap_search_command, build_imap_search_criteria,
    imap_quote, iso_date_to_imap_date,
};
use crate::model::{AttachmentMeta, MessageDetail, MessageSummary};
use crate::sanitize::{html_to_plain_text, sanitize_single_line, sanitize_text};

/// Hard ceiling on raw RFC 5322 input bytes accepted by MIME parsing (2 MiB).
pub const MAX_MIME_INPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_MIME_DEPTH: usize = 16;
const MAX_MIME_PARTS: usize = 256;
const MAX_MIME_ENCODED_NESTING: usize = 0;

const MAX_RECIPIENTS: usize = 64;
const MAX_ATTACHMENTS: usize = 64;
const MAX_FLAGS: usize = 64;
const MAX_LABELS: usize = 64;

pub(crate) const MAX_HEADER_FIELD_CHARS: usize = 512;
const MAX_ADDRESS_CHARS: usize = 256;
const MAX_FILENAME_CHARS: usize = 256;
const MAX_CONTENT_TYPE_CHARS: usize = 128;
const MAX_FLAG_LABEL_CHARS: usize = 128;
const MAX_THREAD_ID_CHARS: usize = 128;

/// Formats the SASL `XOAUTH2` initial client response string (before base64 encoding).
#[must_use]
pub fn format_xoauth2_payload(username: &str, access_token: &str) -> String {
    format!("user={username}\x01auth=Bearer {access_token}\x01\x01")
}

fn bounded_mime_parser() -> MessageParser {
    MessageParser::new()
        .max_depth(MAX_MIME_DEPTH)
        .max_parts(MAX_MIME_PARTS)
        .max_encoded_nesting(MAX_MIME_ENCODED_NESTING)
}

/// Parses an RFC 5322 message (headers-only or full body) into a sanitized [`MessageSummary`].
#[must_use]
pub fn parse_message_summary(
    mailbox: &str,
    uid: u32,
    raw: &[u8],
    flags: Vec<String>,
    thread_id: Option<String>,
    labels: Vec<String>,
    include_snippet: bool,
) -> MessageSummary {
    let bounded = &raw[..raw.len().min(MAX_MIME_INPUT_BYTES)];
    let parser = bounded_mime_parser();
    let parsed = if include_snippet {
        parser.parse(bounded)
    } else {
        parser.parse_headers(bounded)
    };
    let Some(msg) = parsed else {
        return unparseable_summary(mailbox, uid, flags, thread_id, labels);
    };
    build_summary_from_message(
        mailbox,
        uid,
        &msg,
        flags,
        thread_id,
        labels,
        include_snippet,
    )
}

/// Parses a full RFC 5322 message in a single pass into a sanitized [`MessageDetail`].
#[must_use]
pub fn parse_message_detail(
    mailbox: &str,
    uid: u32,
    raw: &[u8],
    flags: Vec<String>,
    thread_id: Option<String>,
    labels: Vec<String>,
    max_body_chars: usize,
) -> MessageDetail {
    let bounded = &raw[..raw.len().min(MAX_MIME_INPUT_BYTES)];
    let Some(msg) = bounded_mime_parser().parse(bounded) else {
        return MessageDetail {
            summary: unparseable_summary(mailbox, uid, flags, thread_id, labels),
            cc: Vec::new(),
            in_reply_to: None,
            body_text: "(unable to parse RFC 5322 message body)".to_string(),
            attachments: Vec::new(),
        };
    };

    let summary = build_summary_from_message(mailbox, uid, &msg, flags, thread_id, labels, false);
    let cc = msg.cc().map_or_default(|a| format_address_list(&a));
    let in_reply_to = msg
        .in_reply_to()
        .and_then(|list| list.iter().next())
        .and_then(format_message_id);
    let body_text = extract_body_text(&msg, max_body_chars);
    let attachments = msg
        .attachments()
        .take(MAX_ATTACHMENTS)
        .map(|part| {
            let raw_ct = part.content_type().map_or_else(
                || "application/octet-stream".to_string(),
                |ct| match ct.subtype() {
                    Some(sub) => format!("{}/{sub}", ct.ctype()),
                    None => ct.ctype().to_string(),
                },
            );
            let cleaned_ct = sanitize_single_line(&raw_ct, MAX_CONTENT_TYPE_CHARS);
            let content_type = if cleaned_ct.is_empty() {
                "application/octet-stream".to_string()
            } else {
                cleaned_ct
            };
            let filename = part
                .attachment_name()
                .map(|name| sanitize_single_line(name, MAX_FILENAME_CHARS))
                .filter(|name| !name.is_empty());
            AttachmentMeta {
                filename,
                content_type,
                size_bytes: part.raw().len(),
            }
        })
        .collect();

    MessageDetail {
        summary,
        cc,
        in_reply_to,
        body_text,
        attachments,
    }
}

fn unparseable_summary(
    mailbox: &str,
    uid: u32,
    flags: Vec<String>,
    thread_id: Option<String>,
    labels: Vec<String>,
) -> MessageSummary {
    MessageSummary {
        mailbox: sanitize_single_line(mailbox, MAX_HEADER_FIELD_CHARS),
        uid,
        message_id: None,
        thread_id: sanitize_optional_thread_id(thread_id),
        subject: "(unparseable message)".to_string(),
        from: String::new(),
        to: Vec::new(),
        date: None,
        flags: sanitize_metadata_list(flags, MAX_FLAGS, MAX_FLAG_LABEL_CHARS),
        labels: sanitize_metadata_list(labels, MAX_LABELS, MAX_FLAG_LABEL_CHARS),
        snippet: None,
    }
}

fn build_summary_from_message(
    mailbox: &str,
    uid: u32,
    msg: &Message<'_>,
    flags: Vec<String>,
    thread_id: Option<String>,
    labels: Vec<String>,
    include_snippet: bool,
) -> MessageSummary {
    let raw_subject = msg.subject().unwrap_or("(no subject)").trim();
    let subject = {
        let cleaned = sanitize_single_line(raw_subject, MAX_HEADER_FIELD_CHARS);
        if cleaned.is_empty() {
            "(no subject)".to_string()
        } else {
            cleaned
        }
    };
    let from_raw = msg
        .from()
        .map_or_default(|a| format_address_list(&a))
        .join(", ");
    let to = msg.to().map_or_default(|a| format_address_list(&a));
    let date = msg.date().map(|d| d.to_rfc3339());
    let message_id = msg.message_id().and_then(format_message_id);
    let snippet = if include_snippet {
        let body = extract_body_text(msg, 240);
        if body.is_empty() { None } else { Some(body) }
    } else {
        None
    };

    MessageSummary {
        mailbox: sanitize_single_line(mailbox, MAX_HEADER_FIELD_CHARS),
        uid,
        message_id,
        thread_id: sanitize_optional_thread_id(thread_id),
        subject,
        from: sanitize_single_line(&from_raw, MAX_HEADER_FIELD_CHARS),
        to,
        date,
        flags: sanitize_metadata_list(flags, MAX_FLAGS, MAX_FLAG_LABEL_CHARS),
        labels: sanitize_metadata_list(labels, MAX_LABELS, MAX_FLAG_LABEL_CHARS),
        snippet,
    }
}

fn extract_body_text(msg: &Message<'_>, max_chars: usize) -> String {
    let decode_budget = max_chars.saturating_mul(4).saturating_add(4096);
    if let Some(plain_part) = msg
        .text_body()
        .find(|part| matches!(part.kind(), PartKind::Text))
        && let Some(plain) = plain_part.text_prefix(decode_budget)
    {
        let sanitized = sanitize_text(&plain, max_chars);
        if !sanitized.is_empty() {
            return sanitized;
        }
    }
    if let Some(html_part) = msg
        .html_body()
        .chain(msg.text_body())
        .find(|part| matches!(part.kind(), PartKind::Html))
        && let Some(html) = html_part.text()
    {
        let converted = html_to_plain_text(&html);
        return sanitize_text(&converted, max_chars);
    }
    String::new()
}

fn format_address_list(addr: &AddressList<'_>) -> Vec<String> {
    addr.mailboxes()
        .take(MAX_RECIPIENTS.saturating_mul(2))
        .filter_map(|entry| match (entry.name(), entry.address()) {
            (Some(name), Some(email)) if !name.trim().is_empty() => {
                Some(format!("{} <{email}>", name.trim()))
            }
            (_, Some(email)) => Some(email.to_string()),
            (Some(name), None) => Some(name.trim().to_string()),
            (None, None) => None,
        })
        .map(|formatted| sanitize_single_line(&formatted, MAX_ADDRESS_CHARS))
        .filter(|s| !s.is_empty())
        .take(MAX_RECIPIENTS)
        .collect()
}

fn format_message_id(raw_id: &str) -> Option<String> {
    let cleaned = sanitize_single_line(raw_id, MAX_HEADER_FIELD_CHARS.saturating_sub(2));
    if cleaned.is_empty() {
        None
    } else {
        Some(format!("<{cleaned}>"))
    }
}

fn sanitize_optional_thread_id(thread_id: Option<String>) -> Option<String> {
    thread_id
        .map(|id| sanitize_single_line(&id, MAX_THREAD_ID_CHARS))
        .filter(|id| !id.is_empty())
}

pub(crate) fn sanitize_metadata_list(
    items: Vec<String>,
    max_items: usize,
    max_chars: usize,
) -> Vec<String> {
    items
        .into_iter()
        .take(max_items.saturating_mul(2))
        .map(|item| sanitize_single_line(&item, max_chars))
        .filter(|s| !s.is_empty())
        .take(max_items)
        .collect()
}
