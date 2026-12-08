//! Pure MIME parsing, XOAUTH2 formatting, and IMAP search query construction.

use mail_parser::{AddressList, MessageParser};

use crate::model::{AttachmentMeta, MessageDetail, MessageSummary};
use crate::sanitize::{html_to_plain_text, sanitize_text};

/// Query parameters for searching an IMAP mailbox.
#[derive(Debug, Clone, Default)]
pub struct MailSearchQuery {
    /// Mailbox name (defaults to `INBOX`).
    pub mailbox: Option<String>,
    /// Free-text or Gmail `X-GM-RAW` query string.
    pub query: Option<String>,
    /// Optional sender filter.
    pub from: Option<String>,
    /// Optional subject filter.
    pub subject: Option<String>,
    /// Optional `YYYY-MM-DD` start date filter.
    pub since: Option<String>,
    /// If true, restrict to unread (`UNSEEN`) messages.
    pub unread_only: bool,
}

/// Formats the SASL `XOAUTH2` initial client response string (before base64 encoding).
#[must_use]
pub fn format_xoauth2_payload(username: &str, access_token: &str) -> String {
    format!("user={username}\x01auth=Bearer {access_token}\x01\x01")
}

/// Builds an IMAP `SEARCH` criteria string, using Gmail's `X-GM-RAW` when supported.
#[must_use]
pub fn build_imap_search_criteria(params: &MailSearchQuery, supports_gmail_ext: bool) -> String {
    if supports_gmail_ext {
        let mut raw_parts = Vec::new();
        if let Some(q) = params
            .query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw_parts.push(q.to_string());
        }
        if let Some(from) = params
            .from
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw_parts.push(format!("from:{from}"));
        }
        if let Some(subj) = params
            .subject
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw_parts.push(format!("subject:({subj})"));
        }
        if let Some(since) = params
            .since
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw_parts.push(format!("after:{}", since.replace('-', "/")));
        }
        if params.unread_only {
            raw_parts.push("is:unread".to_string());
        }
        if raw_parts.is_empty() {
            return "ALL".to_string();
        }
        let joined = raw_parts.join(" ");
        return format!("X-GM-RAW {}", imap_quote(&joined));
    }

    let mut terms = Vec::new();
    if params.unread_only {
        terms.push("UNSEEN".to_string());
    }
    if let Some(from) = params
        .from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        terms.push(format!("FROM {}", imap_quote(from)));
    }
    if let Some(subj) = params
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        terms.push(format!("SUBJECT {}", imap_quote(subj)));
    }
    if let Some(since) = params.since.as_deref().and_then(iso_date_to_imap_date) {
        terms.push(format!("SINCE {since}"));
    }
    if let Some(q) = params
        .query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        terms.push(format!("TEXT {}", imap_quote(q)));
    }

    if terms.is_empty() {
        "ALL".to_string()
    } else {
        terms.join(" ")
    }
}

/// Parses an RFC 5322 message (headers-only or full body) into a [`MessageSummary`].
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
    let parsed = MessageParser::default().parse(raw);
    let Some(msg) = parsed else {
        return MessageSummary {
            mailbox: mailbox.to_string(),
            uid,
            message_id: None,
            thread_id,
            subject: "(unparseable message)".to_string(),
            from: String::new(),
            to: Vec::new(),
            date: None,
            flags,
            labels,
            snippet: None,
        };
    };

    let subject = msg.subject().unwrap_or("(no subject)").trim().to_string();
    let from = msg
        .from()
        .map_or_default(|a| format_address_list(&a))
        .join(", ");
    let to = msg.to().map_or_default(|a| format_address_list(&a));
    let date = msg.date().map(|d| d.to_rfc3339());
    let message_id = msg.message_id().map(|id| format!("<{id}>"));
    let snippet = if include_snippet {
        let body = extract_body_text(&msg, 240);
        if body.is_empty() { None } else { Some(body) }
    } else {
        None
    };

    MessageSummary {
        mailbox: mailbox.to_string(),
        uid,
        message_id,
        thread_id,
        subject: sanitize_text(&subject, 512),
        from: sanitize_text(&from, 512),
        to,
        date,
        flags,
        labels,
        snippet,
    }
}

/// Parses a full RFC 5322 message into a sanitized [`MessageDetail`].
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
    let summary = parse_message_summary(mailbox, uid, raw, flags, thread_id, labels, false);
    let Some(msg) = MessageParser::default().parse(raw) else {
        return MessageDetail {
            summary,
            cc: Vec::new(),
            in_reply_to: None,
            body_text: "(unable to parse RFC 5322 message body)".to_string(),
            attachments: Vec::new(),
        };
    };

    let cc = msg.cc().map_or_default(|a| format_address_list(&a));
    let in_reply_to = msg
        .in_reply_to()
        .and_then(|list| list.iter().next())
        .map(|s| format!("<{s}>"));
    let body_text = extract_body_text(&msg, max_body_chars);
    let attachments = msg
        .attachments()
        .map(|part| {
            let content_type = part.content_type().map_or_else(
                || "application/octet-stream".to_string(),
                |ct| match ct.subtype() {
                    Some(sub) => format!("{}/{sub}", ct.ctype()),
                    None => ct.ctype().to_string(),
                },
            );
            AttachmentMeta {
                filename: part.attachment_name().map(ToString::to_string),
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

fn extract_body_text(msg: &mail_parser::Message<'_>, max_chars: usize) -> String {
    if let Some(plain) = msg.body_text(0) {
        return sanitize_text(&plain, max_chars);
    }
    if let Some(html) = msg.body_html(0) {
        let converted = html_to_plain_text(&html);
        return sanitize_text(&converted, max_chars);
    }
    String::new()
}

fn format_address_list(addr: &AddressList<'_>) -> Vec<String> {
    addr.mailboxes()
        .filter_map(|entry| match (entry.name(), entry.address()) {
            (Some(name), Some(email)) if !name.trim().is_empty() => {
                Some(format!("{} <{email}>", name.trim()))
            }
            (_, Some(email)) => Some(email.to_string()),
            (Some(name), None) => Some(name.trim().to_string()),
            (None, None) => None,
        })
        .collect()
}

/// Quotes a string as an IMAP quoted string, stripping CR/LF to prevent command injection.
#[must_use]
pub fn imap_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '\\' | '"' => {
                out.push('\\');
                out.push(ch);
            }
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Converts `YYYY-MM-DD` to IMAP date syntax (`DD-Mon-YYYY`).
#[must_use]
pub fn iso_date_to_imap_date(iso: &str) -> Option<String> {
    let parts: Vec<&str> = iso.trim().split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let year: u16 = parts[0].parse().ok()?;
    let month: u8 = parts[1].parse().ok()?;
    let day: u8 = parts[2].parse().ok()?;
    let month_name = match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        12 => "Dec",
        _ => return None,
    };
    if !(1..=31).contains(&day) {
        return None;
    }
    Some(format!("{day:02}-{month_name}-{year:04}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_gmail_and_standard_imap_queries() {
        let q = MailSearchQuery {
            mailbox: None,
            query: Some("invoice".into()),
            from: Some("billing@example.com".into()),
            subject: None,
            since: Some("2026-03-05".into()),
            unread_only: true,
        };
        let gmail = build_imap_search_criteria(&q, true);
        assert_eq!(
            gmail,
            r#"X-GM-RAW "invoice from:billing@example.com after:2026/03/05 is:unread""#
        );

        let std_imap = build_imap_search_criteria(&q, false);
        assert_eq!(
            std_imap,
            r#"UNSEEN FROM "billing@example.com" SINCE 05-Mar-2026 TEXT "invoice""#
        );
    }

    #[test]
    fn imap_quote_strips_crlf_injection() {
        assert_eq!(
            imap_quote("hello\r\nLOGOUT\n\"world\""),
            r#""hello  LOGOUT \"world\"""#
        );
    }

    #[test]
    fn parses_rfc5322_message_detail_and_attachments() {
        let raw = b"From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.com>\r\n\
Subject: Weekly Report\r\n\
Date: Mon, 07 Dec 2026 10:00:00 -0600\r\n\
Message-ID: <abc123@example.com>\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Hi Bob,\r\nEverything looks green.\r\n";

        let detail = parse_message_detail(
            "INBOX",
            42,
            raw,
            vec!["\\Seen".into()],
            Some("998877".into()),
            vec!["\\Inbox".into()],
            4096,
        );
        assert_eq!(detail.summary.uid, 42);
        assert_eq!(detail.summary.subject, "Weekly Report");
        assert_eq!(detail.summary.from, "Alice <alice@example.com>");
        assert_eq!(
            detail.summary.message_id.as_deref(),
            Some("<abc123@example.com>")
        );
        assert!(detail.body_text.contains("Everything looks green."));
    }
}
