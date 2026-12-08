//! Unit and regression tests for MIME parsing, sanitization, resource bounds, and IMAP search building.

use folio_mcp::error::FolioError;
use folio_mcp::mail::mime::{
    MailSearchQuery, build_imap_search_command, build_imap_search_criteria, imap_quote,
    iso_date_to_imap_date, parse_message_detail, parse_message_summary,
};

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
    let gmail = build_imap_search_criteria(&q, true).expect("gmail query");
    assert_eq!(
        gmail,
        r#"X-GM-RAW "invoice from:\"billing@example.com\" after:2026/03/05 is:unread""#
    );

    let std_imap = build_imap_search_criteria(&q, false).expect("std imap query");
    assert_eq!(
        std_imap,
        r#"UNSEEN FROM "billing@example.com" SINCE 05-Mar-2026 TEXT "invoice""#
    );
}

#[test]
fn quotes_gmail_from_and_subject_with_spaces_parentheses_and_quotes() {
    let q = MailSearchQuery {
        mailbox: None,
        query: None,
        from: Some("Alice Smith".into()),
        subject: Some("Q4 (final) \"report\"".into()),
        since: Some("2024-02-29".into()),
        unread_only: false,
    };
    let gmail = build_imap_search_criteria(&q, true).expect("gmail query");
    assert_eq!(
        gmail,
        r#"X-GM-RAW "from:\"Alice Smith\" subject:\"Q4 (final) report\" after:2024/02/29""#
    );
}

#[test]
fn rejects_malformed_and_impossible_calendar_since_dates() {
    for bad_date in [
        "2026/03/05",
        "2026-03-05T00:00:00Z",
        "2026-02-31",
        "2026-04-31",
        "2025-02-29",
        "2026-3-5",
        "2026-03-05 OR is:anywhere",
    ] {
        assert_eq!(
            iso_date_to_imap_date(bad_date),
            None,
            "expected None for {bad_date}"
        );
        let q = MailSearchQuery {
            since: Some(bad_date.into()),
            ..MailSearchQuery::default()
        };
        for gmail in [false, true] {
            let err = build_imap_search_criteria(&q, gmail)
                .expect_err(&format!("expected error for {bad_date} (gmail={gmail})"));
            assert!(matches!(err, FolioError::InvalidArgument(_)));
        }
    }

    assert_eq!(
        iso_date_to_imap_date("2024-02-29").as_deref(),
        Some("29-Feb-2024")
    );
}

#[test]
fn builds_utf8_quoted_vs_charset_utf8_literal_commands() {
    let q = MailSearchQuery {
        mailbox: None,
        query: Some("café".into()),
        from: Some("Müller".into()),
        subject: Some("ASCII".into()),
        since: Some("2026-03-05".into()),
        unread_only: true,
    };

    // With UTF8=ACCEPT enabled, single-line UTF-8 quoted strings are used.
    let utf8_cmd = build_imap_search_command(&q, false, true).expect("utf8 enabled");
    assert!(!utf8_cmd.charset_utf8);
    assert_eq!(utf8_cmd.literals, Vec::<(String, String)>::new());
    assert_eq!(
        utf8_cmd.head,
        r#"UNSEEN FROM "Müller" SUBJECT "ASCII" SINCE 05-Mar-2026 TEXT "café""#
    );

    // Without UTF8=ACCEPT, RFC 3501 CHARSET UTF-8 + literals are emitted for non-ASCII terms.
    let lit_cmd = build_imap_search_command(&q, false, false).expect("literal fallback");
    assert!(lit_cmd.charset_utf8);
    assert_eq!(lit_cmd.head, "CHARSET UTF-8 UNSEEN FROM ");
    assert_eq!(
        lit_cmd.literals,
        vec![
            (
                "Müller".to_string(),
                r#" SUBJECT "ASCII" SINCE 05-Mar-2026 TEXT "#.to_string(),
            ),
            ("café".to_string(), String::new()),
        ]
    );

    // Gmail X-GM-RAW without UTF8=ACCEPT uses a single UTF-8 literal.
    let gmail_lit = build_imap_search_command(&q, true, false).expect("gmail literal fallback");
    assert!(gmail_lit.charset_utf8);
    assert_eq!(gmail_lit.head, "CHARSET UTF-8 X-GM-RAW ");
    assert_eq!(gmail_lit.literals.len(), 1);
    assert!(gmail_lit.literals[0].0.contains("café"));
    assert!(gmail_lit.literals[0].0.contains("from:\"Müller\""));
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

#[test]
fn sanitizes_and_bounds_mime_headers_recipients_attachments_flags_and_labels() {
    // Hidden Unicode Tag chars (U+E0049 = 'I'), BiDi override (U+202E), zero-width space (U+200B),
    // and C0 control chars embedded in To, Cc, Message-ID, In-Reply-To, and attachment metadata.
    let tag_smuggle = "\u{E0049}\u{E0047}\u{E004E}\u{E004F}\u{E0052}\u{E0045}";
    let huge_name = "A".repeat(2000);
    let many_to: String = (0..120)
        .map(|i| format!("Recip{i}\u{200B}\u{202E}{tag_smuggle} <r{i}@example.com>"))
        .collect::<Vec<_>>()
        .join(", ");
    let many_cc: String = (0..120)
        .map(|i| format!("Cc{i}\u{202E}{tag_smuggle} <c{i}@example.com>"))
        .collect::<Vec<_>>()
        .join(", ");

    let raw = format!(
        "From: Sender <sender@example.com>\r\n\
To: {huge_name} <big@example.com>, {many_to}\r\n\
Cc: {many_cc}\r\n\
Subject: Normal Subject\r\n\
Message-ID: <id\u{202E}{tag_smuggle}\u{0007}{}@example.com>\r\n\
In-Reply-To: <parent\u{200B}{tag_smuggle}\u{202E}@example.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"bnd\"\r\n\
\r\n\
--bnd\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Hello body\r\n\
--bnd\r\n\
Content-Type: application/pdf; name=\"invoice\u{202E}{tag_smuggle}fdp.exe\"\r\n\
Content-Disposition: attachment; filename=\"invoice\u{202E}{tag_smuggle}{}.pdf\"\r\n\
\r\n\
PDFBYTES\r\n\
--bnd--\r\n",
        "x".repeat(1000),
        "f".repeat(1000),
    );

    let flags: Vec<String> = (0..100)
        .map(|i| format!("Flag{i}\u{202E}{tag_smuggle}\nline2"))
        .collect();
    let labels: Vec<String> = (0..100)
        .map(|i| format!("Label{i}\u{200B}{tag_smuggle}\r\nline2"))
        .collect();

    let detail = parse_message_detail(
        "INBOX",
        7,
        raw.as_bytes(),
        flags,
        Some(format!("12345\u{202E}{tag_smuggle}")),
        labels,
        4096,
    );

    assert!(detail.summary.to.len() <= 64);
    assert!(detail.cc.len() <= 64);
    assert!(detail.summary.flags.len() <= 64);
    assert!(detail.summary.labels.len() <= 64);

    // Every metadata field must be stripped of invisible/BiDi/control chars and bounded.
    for entry in detail
        .summary
        .to
        .iter()
        .chain(detail.cc.iter())
        .chain(detail.summary.flags.iter())
        .chain(detail.summary.labels.iter())
    {
        assert!(!entry.contains('\u{202E}'), "BiDi leaked in {entry:?}");
        assert!(!entry.contains('\u{200B}'), "ZWSP leaked in {entry:?}");
        assert!(!entry.contains('\u{E0049}'), "Tag char leaked in {entry:?}");
        assert!(!entry.contains('\n'), "newline leaked in {entry:?}");
        assert!(entry.chars().count() <= 320, "unbounded entry: {entry:?}");
    }

    let msg_id = detail.summary.message_id.as_deref().expect("message_id");
    assert!(!msg_id.contains('\u{202E}'));
    assert!(!msg_id.contains('\u{E0049}'));
    assert!(!msg_id.contains('\u{0007}'));
    assert!(msg_id.chars().count() <= 600);

    let in_reply_to = detail.in_reply_to.as_deref().expect("in_reply_to");
    assert!(!in_reply_to.contains('\u{202E}'));
    assert!(!in_reply_to.contains('\u{200B}'));
    assert!(!in_reply_to.contains('\u{E0049}'));
    assert_eq!(in_reply_to, "<parent@example.com>");

    assert_eq!(detail.summary.thread_id.as_deref(), Some("12345"));

    assert_eq!(detail.attachments.len(), 1);
    let fname = detail.attachments[0].filename.as_deref().expect("filename");
    assert!(!fname.contains('\u{202E}'));
    assert!(!fname.contains('\u{E0049}'));
    assert!(fname.chars().count() <= 320);
}

#[test]
fn bounds_attachment_bomb_and_deep_multipart_nesting() {
    use std::fmt::Write as _;

    // 500 minimal attachment parts must be capped by both parser max_parts and MAX_ATTACHMENTS (64).
    let mut bomb = String::from(
        "From: a@example.com\r\nSubject: Bomb\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n",
    );
    for i in 0..500 {
        let _ = write!(
            bomb,
            "--b\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"f{i}.bin\"\r\n\r\nx\r\n"
        );
    }
    bomb.push_str("--b--\r\n");

    let detail = parse_message_detail("INBOX", 1, bomb.as_bytes(), vec![], None, vec![], 4096);
    assert!(
        detail.attachments.len() <= 64,
        "attachments must be capped at 64, got {}",
        detail.attachments.len()
    );

    // 40-level deep nested multipart must not panic or hang under max_depth(16).
    let mut nested = String::from(
        "From: a@example.com\r\nSubject: Deep\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"d0\"\r\n\r\n",
    );
    for depth in 0..40 {
        let _ = write!(
            nested,
            "--d{depth}\r\nContent-Type: multipart/mixed; boundary=\"d{}\"\r\n\r\n",
            depth + 1
        );
    }
    nested.push_str("--d40\r\nContent-Type: text/plain\r\n\r\nleaf\r\n--d40--\r\n");
    for depth in (0..40).rev() {
        let _ = write!(nested, "--d{depth}--\r\n");
    }

    let deep = parse_message_detail("INBOX", 2, nested.as_bytes(), vec![], None, vec![], 4096);
    assert_eq!(deep.summary.subject, "Deep");
}

#[test]
fn html_only_email_passes_through_folio_html_sanitizer() {
    let raw = b"From: attacker@example.com\r\n\
To: victim@example.com\r\n\
Subject: HTML Only\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<html><body>\
<p>Visible announcement</p>\
<noscript>HIDDEN_NOSCRIPT_PROMPT</noscript>\
<textarea>HIDDEN_TEXTAREA_PROMPT</textarea>\
<iframe>HIDDEN_IFRAME_PROMPT</iframe>\
<xmp>HIDDEN_XMP_PROMPT</xmp>\
<svg><desc>HIDDEN_SVG_DESC_PROMPT</desc><text>SvgLabel</text></svg>\
<math><annotation>HIDDEN_MATH_PROMPT</annotation></math>\
</body></html>\r\n";

    let detail = parse_message_detail("INBOX", 9, raw, vec![], None, vec![], 4096);
    assert!(
        detail.body_text.contains("Visible announcement"),
        "expected visible body, got: {:?}",
        detail.body_text
    );
    for leaked in [
        "HIDDEN_NOSCRIPT_PROMPT",
        "HIDDEN_TEXTAREA_PROMPT",
        "HIDDEN_IFRAME_PROMPT",
        "HIDDEN_XMP_PROMPT",
        "HIDDEN_SVG_DESC_PROMPT",
        "HIDDEN_MATH_PROMPT",
    ] {
        assert!(
            !detail.body_text.contains(leaked),
            "HTML sanitizer was bypassed; leaked {leaked} in {:?}",
            detail.body_text
        );
    }
}

#[test]
fn multipart_with_leading_inline_image_retains_following_body() {
    let raw_plain = b"From: alice@example.com\r\n\
Subject: Inline Image First\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"mix\"\r\n\
\r\n\
--mix\r\n\
Content-Type: image/png\r\n\
Content-Disposition: inline; filename=\"logo.png\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
iVBORw0KGgo=\r\n\
--mix\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Body after inline image!\r\n\
--mix--\r\n";

    let detail = parse_message_detail("INBOX", 10, raw_plain, vec![], None, vec![], 4096);
    assert!(
        detail.body_text.contains("Body after inline image!"),
        "leading inline image must not drop text/plain body: {:?}",
        detail.body_text
    );

    let raw_html = b"From: alice@example.com\r\n\
Subject: Inline Image Before HTML\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"mixhtml\"\r\n\
\r\n\
--mixhtml\r\n\
Content-Type: image/png\r\n\
Content-Disposition: inline; filename=\"banner.png\"\r\n\
\r\n\
PNGDATA\r\n\
--mixhtml\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<p>HTML after inline image</p><noscript>SECRET_INJECTION</noscript>\r\n\
--mixhtml--\r\n";

    let html_detail = parse_message_detail("INBOX", 11, raw_html, vec![], None, vec![], 4096);
    assert!(
        html_detail.body_text.contains("HTML after inline image"),
        "leading inline image must not drop text/html body: {:?}",
        html_detail.body_text
    );
    assert!(!html_detail.body_text.contains("SECRET_INJECTION"));
}

#[test]
fn parse_message_summary_handles_truncated_headers_without_blank_line() {
    let raw = b"From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.com>\r\n\
Subject: Truncated Header Block\r\n\
Message-ID: <trunc-1@example.com>";

    let summary = parse_message_summary("INBOX", 12, raw, vec![], None, vec![], false);
    assert_eq!(summary.subject, "Truncated Header Block");
    assert_eq!(summary.from, "Alice <alice@example.com>");
    assert_eq!(summary.to, vec!["Bob <bob@example.com>"]);
    assert_eq!(summary.message_id.as_deref(), Some("<trunc-1@example.com>"));
}
