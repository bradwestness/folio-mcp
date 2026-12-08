//! IMAP search query construction, RFC 3501 / RFC 6855 quoting/literals, and date validation.

use chrono::{Datelike, NaiveDate};

use crate::error::{FolioError, Result};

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

/// Prepared IMAP `UID SEARCH` criteria, optionally split into RFC 3501 literals for
/// non-ASCII queries when the server has not enabled `UTF8=ACCEPT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapSearchCommand {
    /// Whether `CHARSET UTF-8` is prefixed to the search criteria.
    pub charset_utf8: bool,
    /// Leading criteria text (complete criteria when `literals` is empty).
    pub head: String,
    /// Alternating `(literal_utf8_text, trailing_criteria_text)` pairs following `head`.
    pub literals: Vec<(String, String)>,
}

/// Builds an IMAP `SEARCH` criteria string, using Gmail's `X-GM-RAW` when supported.
pub fn build_imap_search_criteria(
    params: &MailSearchQuery,
    supports_gmail_ext: bool,
) -> Result<String> {
    build_imap_search_command(params, supports_gmail_ext, true).map(|cmd| cmd.head)
}

/// Builds a structured IMAP `SEARCH` command that stays RFC 3501 / RFC 6855 compliant
/// for both ASCII and UTF-8 search terms.
pub fn build_imap_search_command(
    params: &MailSearchQuery,
    supports_gmail_ext: bool,
    utf8_enabled: bool,
) -> Result<ImapSearchCommand> {
    let since_date = params
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_iso_date)
        .transpose()?;

    if supports_gmail_ext {
        return build_gmail_search_command(params, since_date, utf8_enabled);
    }

    build_standard_search_command(params, since_date, utf8_enabled)
}

fn build_gmail_search_command(
    params: &MailSearchQuery,
    since_date: Option<NaiveDate>,
    utf8_enabled: bool,
) -> Result<ImapSearchCommand> {
    let mut raw_parts = Vec::new();
    if let Some(q) = clean_optional_term(params.query.as_deref(), "query")? {
        raw_parts.push(q);
    }
    if let Some(from) = clean_optional_term(params.from.as_deref(), "from")? {
        raw_parts.push(format_gmail_field("from", &from)?);
    }
    if let Some(subj) = clean_optional_term(params.subject.as_deref(), "subject")? {
        raw_parts.push(format_gmail_field("subject", &subj)?);
    }
    if let Some(date) = since_date {
        raw_parts.push(format!(
            "after:{:04}/{:02}/{:02}",
            date.year(),
            date.month(),
            date.day()
        ));
    }
    if params.unread_only {
        raw_parts.push("is:unread".to_string());
    }
    if raw_parts.is_empty() {
        return Ok(ImapSearchCommand {
            charset_utf8: false,
            head: "ALL".to_string(),
            literals: Vec::new(),
        });
    }

    let joined = raw_parts.join(" ");
    if utf8_enabled || joined.is_ascii() {
        Ok(ImapSearchCommand {
            charset_utf8: false,
            head: format!("X-GM-RAW {}", imap_quote(&joined)),
            literals: Vec::new(),
        })
    } else {
        Ok(ImapSearchCommand {
            charset_utf8: true,
            head: "CHARSET UTF-8 X-GM-RAW ".to_string(),
            literals: vec![(joined, String::new())],
        })
    }
}

enum SearchTerm {
    Raw(String),
    KeywordArg(&'static str, String),
}

fn build_standard_search_command(
    params: &MailSearchQuery,
    since_date: Option<NaiveDate>,
    utf8_enabled: bool,
) -> Result<ImapSearchCommand> {
    let mut terms = Vec::new();
    if params.unread_only {
        terms.push(SearchTerm::Raw("UNSEEN".to_string()));
    }
    if let Some(from) = clean_optional_term(params.from.as_deref(), "from")? {
        terms.push(SearchTerm::KeywordArg("FROM", from));
    }
    if let Some(subj) = clean_optional_term(params.subject.as_deref(), "subject")? {
        terms.push(SearchTerm::KeywordArg("SUBJECT", subj));
    }
    if let Some(date) = since_date {
        terms.push(SearchTerm::Raw(format!("SINCE {}", format_imap_date(date))));
    }
    if let Some(q) = clean_optional_term(params.query.as_deref(), "query")? {
        terms.push(SearchTerm::KeywordArg("TEXT", q));
    }

    if terms.is_empty() {
        return Ok(ImapSearchCommand {
            charset_utf8: false,
            head: "ALL".to_string(),
            literals: Vec::new(),
        });
    }

    let has_non_ascii = terms.iter().any(|t| match t {
        SearchTerm::Raw(_) => false,
        SearchTerm::KeywordArg(_, val) => !val.is_ascii(),
    });

    if utf8_enabled || !has_non_ascii {
        let joined = terms
            .into_iter()
            .map(|t| match t {
                SearchTerm::Raw(s) => s,
                SearchTerm::KeywordArg(k, v) => format!("{k} {}", imap_quote(&v)),
            })
            .collect::<Vec<_>>()
            .join(" ");
        return Ok(ImapSearchCommand {
            charset_utf8: false,
            head: joined,
            literals: Vec::new(),
        });
    }

    let mut head = String::from("CHARSET UTF-8");
    let mut literals: Vec<(String, String)> = Vec::new();
    for term in terms {
        let target = literals.last_mut().map_or(&mut head, |(_, tail)| tail);
        target.push(' ');
        match term {
            SearchTerm::Raw(s) => target.push_str(&s),
            SearchTerm::KeywordArg(k, v) if v.is_ascii() => {
                target.push_str(k);
                target.push(' ');
                target.push_str(&imap_quote(&v));
            }
            SearchTerm::KeywordArg(k, v) => {
                target.push_str(k);
                target.push(' ');
                literals.push((v, String::new()));
            }
        }
    }

    Ok(ImapSearchCommand {
        charset_utf8: true,
        head,
        literals,
    })
}

fn clean_optional_term(raw: Option<&str>, field: &str) -> Result<Option<String>> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let cleaned = sanitize_imap_search_text(trimmed);
    if cleaned.is_empty() {
        return Err(FolioError::InvalidArgument(format!(
            "search filter '{field}' contains no valid characters"
        )));
    }
    Ok(Some(cleaned))
}

fn sanitize_imap_search_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

fn format_gmail_field(field: &str, value: &str) -> Result<String> {
    let safe: String = value
        .chars()
        .filter(|&c| !matches!(c, '"' | '\\') && !c.is_control())
        .collect();
    let trimmed = safe.trim();
    if trimmed.is_empty() {
        return Err(FolioError::InvalidArgument(format!(
            "search filter '{field}' contains no searchable characters"
        )));
    }
    Ok(format!("{field}:\"{trimmed}\""))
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

/// Converts `YYYY-MM-DD` to IMAP date syntax (`DD-Mon-YYYY`), rejecting impossible calendar dates.
#[must_use]
pub fn iso_date_to_imap_date(iso: &str) -> Option<String> {
    parse_iso_date(iso).ok().map(format_imap_date)
}

fn parse_iso_date(iso: &str) -> Result<NaiveDate> {
    let trimmed = iso.trim();
    let bytes = trimmed.as_bytes();
    let valid_shape = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(idx, b)| idx == 4 || idx == 7 || b.is_ascii_digit());
    if !valid_shape {
        return Err(FolioError::InvalidArgument(format!(
            "since date '{trimmed}' must be in YYYY-MM-DD format"
        )));
    }
    NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").map_err(|_| {
        FolioError::InvalidArgument(format!(
            "since date '{trimmed}' is not a valid calendar date"
        ))
    })
}

fn format_imap_date(date: NaiveDate) -> String {
    let month_name = match date.month() {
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
        _ => "Dec",
    };
    format!("{:02}-{month_name}-{:04}", date.day(), date.year())
}
