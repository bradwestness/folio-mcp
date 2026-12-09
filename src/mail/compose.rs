//! RFC 5322 plain-text message composition, address validation, and MIME header encoding.

use std::fmt::Write as _;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use uuid::Uuid;

use crate::error::{FolioError, Result};

/// Maximum allowed outbound/draft email body size (256 KiB).
pub const MAX_OUTBOUND_BODY_BYTES: usize = 256 * 1024;

/// Inputs for composing a draft or outbound email.
#[derive(Debug, Clone)]
pub struct OutboundEmail {
    /// Sender address (`From:`).
    pub from: String,
    /// Primary recipients (`To:`).
    pub to: Vec<String>,
    /// Optional CC recipients (`Cc:`).
    pub cc: Vec<String>,
    /// Subject line.
    pub subject: String,
    /// Plain-text message body.
    pub body: String,
    /// Optional `In-Reply-To` Message-ID header.
    pub in_reply_to: Option<String>,
}

/// Validates an email address token used in RFC 5322 headers and SMTP envelopes.
pub fn validate_email_address(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 254 {
        return Err(FolioError::InvalidArgument(format!(
            "invalid email address length: '{trimmed}'"
        )));
    }
    if trimmed.chars().any(|c| {
        !c.is_ascii() || c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';')
    }) {
        return Err(FolioError::InvalidArgument(format!(
            "email address contains forbidden characters: '{trimmed}'"
        )));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(FolioError::InvalidArgument(format!(
            "email address missing '@': '{trimmed}'"
        )));
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') || !domain.contains('.') {
        return Err(FolioError::InvalidArgument(format!(
            "malformed email address: '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates a single-line RFC 5322 header value against CR/LF/NUL header injection
/// and enforces the 998-byte RFC 5322 physical line limit including `"{field}: "`.
pub fn sanitize_header_value(raw: &str, field: &str) -> Result<String> {
    if raw.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(FolioError::InvalidArgument(format!(
            "header '{field}' must not contain CR, LF, or NUL characters"
        )));
    }
    let trimmed = raw.trim();
    let max_value_bytes = 998usize.saturating_sub(field.len().saturating_add(2));
    if trimmed.len() > max_value_bytes {
        return Err(FolioError::InvalidArgument(format!(
            "header '{field}' exceeds 998-byte RFC 5322 line limit"
        )));
    }
    Ok(trimmed.to_string())
}

/// Builds a strictly validated RFC 5322 / RFC 5321 7-bit-clean plain-text email with CRLF endings.
pub fn build_rfc5322_message(email: &OutboundEmail) -> Result<(String, Vec<u8>)> {
    let from = validate_email_address(&email.from)?;
    if email.to.is_empty() {
        return Err(FolioError::InvalidArgument(
            "at least one 'to' recipient is required".into(),
        ));
    }
    let to_clean: Vec<String> = email
        .to
        .iter()
        .map(|addr| validate_email_address(addr))
        .collect::<Result<_>>()?;
    let cc_clean: Vec<String> = email
        .cc
        .iter()
        .map(|addr| validate_email_address(addr))
        .collect::<Result<_>>()?;

    let subject = sanitize_header_value(&email.subject, "Subject")?;
    if email.body.contains('\0') {
        return Err(FolioError::InvalidArgument(
            "message body must not contain NUL bytes".into(),
        ));
    }
    if email.body.len() > MAX_OUTBOUND_BODY_BYTES {
        return Err(FolioError::InvalidArgument(format!(
            "message body exceeds {MAX_OUTBOUND_BODY_BYTES} byte limit"
        )));
    }

    let domain = from.split_once('@').map_or("folio-mcp.local", |(_, d)| d);
    let message_id = format!("<{}@{domain}>", Uuid::new_v4());
    let date = Utc::now().to_rfc2822();

    let mut raw = String::with_capacity(email.body.len() + 512);
    let _ = write!(raw, "From: {from}\r\n");
    let _ = write!(raw, "To: {}\r\n", to_clean.join(",\r\n "));
    if !cc_clean.is_empty() {
        let _ = write!(raw, "Cc: {}\r\n", cc_clean.join(",\r\n "));
    }
    let _ = write!(raw, "Subject: {}\r\n", encode_subject_header(&subject));
    let _ = write!(raw, "Date: {date}\r\n");
    let _ = write!(raw, "Message-ID: {message_id}\r\n");
    if let Some(reply) = email
        .in_reply_to
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let safe_reply = sanitize_header_value(reply, "In-Reply-To")?;
        if !safe_reply.is_ascii() {
            return Err(FolioError::InvalidArgument(
                "header 'in_reply_to' must contain only ASCII characters".into(),
            ));
        }
        let _ = write!(raw, "In-Reply-To: {safe_reply}\r\n");
        let _ = write!(raw, "References: {safe_reply}\r\n");
    }
    raw.push_str("MIME-Version: 1.0\r\n");
    raw.push_str("Content-Type: text/plain; charset=utf-8\r\n");

    let normalized = email.body.replace("\r\n", "\n").replace('\r', "\n");
    let needs_base64 = !normalized.is_ascii() || normalized.split('\n').any(|l| l.len() > 998);
    if needs_base64 {
        raw.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        let mut crlf_body = String::with_capacity(normalized.len() + 64);
        for line in normalized.split('\n') {
            crlf_body.push_str(line);
            crlf_body.push_str("\r\n");
        }
        let encoded = BASE64.encode(crlf_body.as_bytes());
        for chunk in encoded.as_bytes().chunks(76) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                raw.push_str(line);
                raw.push_str("\r\n");
            }
        }
    } else {
        raw.push_str("Content-Transfer-Encoding: 7bit\r\n\r\n");
        for line in normalized.split('\n') {
            raw.push_str(line);
            raw.push_str("\r\n");
        }
    }

    Ok((message_id, raw.into_bytes()))
}

fn encode_subject_header(subject: &str) -> String {
    // Split on UTF-8 char boundaries into <=45-byte chunks (60 Base64 chars => <=72-char encoded-word).
    const MAX_CHUNK_BYTES: usize = 45;
    if subject.is_ascii() {
        return subject.to_string();
    }
    let mut words = Vec::new();
    let mut start = 0usize;
    while start < subject.len() {
        let mut end = start;
        for (offset, ch) in subject[start..].char_indices() {
            let next_end = start + offset + ch.len_utf8();
            if next_end - start > MAX_CHUNK_BYTES && end > start {
                break;
            }
            end = next_end;
        }
        let encoded = BASE64.encode(&subject.as_bytes()[start..end]);
        words.push(format!("=?UTF-8?B?{encoded}?="));
        start = end;
    }
    words.join("\r\n ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_header_and_address_injection() {
        assert!(validate_email_address("alice@example.com\r\nRCPT TO:evil@x.com").is_err());
        assert!(validate_email_address("not-an-email").is_err());
        assert!(sanitize_header_value("Hello\r\nBcc: evil@example.com", "subject").is_err());
    }

    #[test]
    fn builds_valid_rfc5322_message() {
        let email = OutboundEmail {
            from: "alice@example.com".into(),
            to: vec!["bob@example.com".into()],
            cc: vec!["carol@example.com".into()],
            subject: "Quarterly Update".into(),
            body: "Line 1\nLine 2".into(),
            in_reply_to: Some("<orig@example.com>".into()),
        };
        let (msg_id, raw) = build_rfc5322_message(&email).expect("valid message");
        let text = String::from_utf8(raw).expect("utf8");
        assert!(msg_id.starts_with('<') && msg_id.ends_with("@example.com>"));
        assert!(text.contains("From: alice@example.com\r\n"));
        assert!(text.contains("To: bob@example.com\r\n"));
        assert!(text.contains("Cc: carol@example.com\r\n"));
        assert!(text.contains("In-Reply-To: <orig@example.com>\r\n"));
        assert!(text.contains("Content-Transfer-Encoding: 7bit\r\n"));
        assert!(text.contains("\r\n\r\nLine 1\r\nLine 2\r\n"));
    }

    #[test]
    fn enforces_rfc5322_line_limits_nul_rejection_and_mime_encoding() {
        let nul_email = OutboundEmail {
            from: "alice@example.com".into(),
            to: vec!["bob@example.com".into()],
            cc: Vec::new(),
            subject: "Nul".into(),
            body: "before\0after".into(),
            in_reply_to: None,
        };
        assert!(build_rfc5322_message(&nul_email).is_err());

        // Account for "In-Reply-To: " (13 bytes) in the 998-byte physical line limit.
        assert!(sanitize_header_value(&"a".repeat(990), "In-Reply-To").is_err());
        assert!(sanitize_header_value(&"a".repeat(985), "In-Reply-To").is_ok());

        let long_para = "word ".repeat(300);
        let rich = OutboundEmail {
            from: "alice@example.com".into(),
            to: (0..20).map(|i| format!("user{i}@example.com")).collect(),
            cc: Vec::new(),
            subject: "Quarterly — Café Update 🚀".into(),
            body: format!("Résumé: {long_para}"),
            in_reply_to: None,
        };
        let (_, raw) = build_rfc5322_message(&rich).expect("build encoded message");
        let text = String::from_utf8(raw.clone()).expect("7-bit ascii");
        assert!(text.is_ascii());
        assert!(text.contains("Content-Transfer-Encoding: base64\r\n"));
        assert!(text.contains("Subject: =?UTF-8?B?"));
        for line in text.split("\r\n") {
            assert!(line.len() <= 998, "line exceeded 998 bytes: {}", line.len());
        }
        let parsed = mail_parser::MessageParser::default()
            .parse(&raw)
            .expect("round-trip parse");
        assert_eq!(parsed.subject(), Some("Quarterly — Café Update 🚀"));
        assert!(parsed.body_text(0).expect("body").contains(&long_para));
    }
}
