//! SQLite schema inspection, row extraction, and filter helpers for Apple Mail.app's
//! read-only `Envelope Index` database.

use std::collections::HashSet;

use chrono::{NaiveDate, TimeZone, Utc};
use rusqlite::{Connection, params_from_iter, types::Value as SqlValue};

use crate::error::{FolioError, Result};
use crate::macos::emlx::decode_mailbox_url;
use crate::model::MessageSummary;
use crate::sanitize::sanitize_single_line;

pub(crate) const MAX_MAILBOXES: usize = 256;
const MAX_RECIPIENTS_PER_MSG: usize = 64;

#[allow(clippy::struct_excessive_bools)]
pub(crate) struct EnvelopeSchema {
    pub subject_col: &'static str,
    pub has_summaries: bool,
    pub has_recipients: bool,
    pub has_deleted: bool,
    pub has_read: bool,
    pub has_flagged: bool,
    pub has_conversation_id: bool,
}

impl EnvelopeSchema {
    pub(crate) fn detect(conn: &Connection) -> Result<Self> {
        let msg_cols = table_columns(conn, "messages")?;
        if msg_cols.is_empty() {
            return Err(FolioError::Parse(
                "Mail.app Envelope Index is missing the 'messages' table".into(),
            ));
        }
        let subj_cols = table_columns(conn, "subjects")?;
        let subject_col = if subj_cols.contains("subject") {
            "subject"
        } else if subj_cols.contains("comment") {
            "comment"
        } else {
            return Err(FolioError::Parse(
                "Mail.app Envelope Index 'subjects' table has no recognized subject column".into(),
            ));
        };
        let summary_cols = table_columns(conn, "summaries").unwrap_or_default();
        let has_summaries = msg_cols.contains("summary") && summary_cols.contains("summary");
        let has_recipients = !table_columns(conn, "recipients")
            .unwrap_or_default()
            .is_empty();

        Ok(Self {
            subject_col,
            has_summaries,
            has_recipients,
            has_deleted: msg_cols.contains("deleted"),
            has_read: msg_cols.contains("read"),
            has_flagged: msg_cols.contains("flagged"),
            has_conversation_id: msg_cols.contains("conversation_id"),
        })
    }

    pub(crate) fn base_select_sql(&self) -> String {
        let read_expr = if self.has_read {
            "COALESCE(m.read, 0)"
        } else {
            "0"
        };
        let flagged_expr = if self.has_flagged {
            "COALESCE(m.flagged, 0)"
        } else {
            "0"
        };
        let conv_expr = if self.has_conversation_id {
            "m.conversation_id"
        } else {
            "NULL"
        };
        let (summary_expr, summary_join) = if self.has_summaries {
            (
                "sm.summary",
                "LEFT JOIN summaries sm ON m.summary = sm.ROWID",
            )
        } else {
            ("NULL", "")
        };
        format!(
            "SELECT m.ROWID, COALESCE(mb.url, ''), COALESCE(s.{}, ''), \
                    COALESCE(a.address, ''), COALESCE(a.comment, ''), \
                    m.date_received, {read_expr}, {flagged_expr}, {conv_expr}, {summary_expr} \
             FROM messages m \
             LEFT JOIN mailboxes mb ON m.mailbox = mb.ROWID \
             LEFT JOIN subjects s ON m.subject = s.ROWID \
             LEFT JOIN addresses a ON m.sender = a.ROWID \
             {summary_join}",
            self.subject_col
        )
    }
}

pub(crate) struct EnvelopeRow {
    pub rowid: i64,
    pub mailbox_url: String,
    pub subject: String,
    pub sender_addr: String,
    pub sender_name: String,
    pub date_received: Option<i64>,
    pub read: bool,
    pub flagged: bool,
    pub conversation_id: Option<i64>,
    pub summary_snippet: Option<String>,
}

impl EnvelopeRow {
    pub(crate) fn imap_flags(&self) -> Vec<String> {
        let mut flags = Vec::new();
        if self.read {
            flags.push("\\Seen".to_string());
        }
        if self.flagged {
            flags.push("\\Flagged".to_string());
        }
        flags
    }

    pub(crate) fn into_summary(self, to: Vec<String>) -> MessageSummary {
        let mailbox = decode_mailbox_url(&self.mailbox_url);
        let uid = u32::try_from(self.rowid).unwrap_or(u32::MAX);
        let flags = self.imap_flags();
        let from = format_sender(&self.sender_name, &self.sender_addr);
        let date = self
            .date_received
            .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
            .map(|dt| dt.to_rfc3339());
        let subject = sanitize_single_line(&self.subject, 512);
        let subject = if subject.is_empty() {
            "(no subject)".to_string()
        } else {
            subject
        };
        let snippet = self
            .summary_snippet
            .as_deref()
            .map(|s| sanitize_single_line(s, 300))
            .filter(|s| !s.is_empty());

        MessageSummary {
            mailbox,
            uid,
            message_id: None,
            thread_id: self.conversation_id.map(|c| c.to_string()),
            subject,
            from,
            to,
            date,
            flags,
            labels: Vec::new(),
            snippet,
        }
    }
}

pub(crate) fn query_message_rows(
    conn: &Connection,
    sql: &str,
    params: &[SqlValue],
) -> Result<Vec<EnvelopeRow>> {
    let mut stmt = conn.prepare(sql).map_err(sql_err)?;
    let rows = stmt
        .query_map(params_from_iter(params.iter()), |r| {
            Ok(EnvelopeRow {
                rowid: r.get(0)?,
                mailbox_url: r.get(1)?,
                subject: r.get(2)?,
                sender_addr: r.get(3)?,
                sender_name: r.get(4)?,
                date_received: extract_epoch_opt(r.get_ref(5)?),
                read: r.get::<_, i64>(6)? != 0,
                flagged: r.get::<_, i64>(7)? != 0,
                conversation_id: r.get(8)?,
                summary_snippet: r.get(9)?,
            })
        })
        .map_err(sql_err)?;

    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(sql_err)?);
    }
    Ok(out)
}

/// Extracts a UNIX epoch timestamp from a SQLite `INTEGER` or finite in-range `REAL` column
/// (real macOS Mail.app `Envelope Index` databases frequently store `date_received` as `REAL`).
fn extract_epoch_opt(val: rusqlite::types::ValueRef<'_>) -> Option<i64> {
    match val {
        rusqlite::types::ValueRef::Integer(ts) => Some(ts),
        rusqlite::types::ValueRef::Real(ts)
            if ts.is_finite() && (-62_135_596_800.0..=253_402_300_799.0).contains(&ts) =>
        {
            #[allow(clippy::cast_possible_truncation)]
            Some(ts.trunc() as i64)
        }
        _ => None,
    }
}

pub(crate) fn load_recipients(
    conn: &Connection,
    message_rowid: i64,
    has_recipients: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    if !has_recipients {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut stmt = conn
        .prepare(
            "SELECT COALESCE(r.type, 0), COALESCE(a.comment, ''), COALESCE(a.address, '') \
             FROM recipients r \
             LEFT JOIN addresses a ON r.address = a.ROWID \
             WHERE r.message = ? \
             ORDER BY COALESCE(r.position, 0) ASC \
             LIMIT 128",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([message_rowid], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(sql_err)?;

    let mut to = Vec::new();
    let mut cc = Vec::new();
    for row in rows {
        let (kind, name, addr) = row.map_err(sql_err)?;
        let formatted = format_sender(&name, &addr);
        if formatted.is_empty() {
            continue;
        }
        if kind == 1 {
            if cc.len() < MAX_RECIPIENTS_PER_MSG {
                cc.push(formatted);
            }
        } else if to.len() < MAX_RECIPIENTS_PER_MSG {
            to.push(formatted);
        }
    }
    Ok((to, cc))
}

pub(crate) fn matching_mailbox_ids(conn: &Connection, requested: &str) -> Result<Vec<i64>> {
    let mut stmt = conn
        .prepare("SELECT ROWID, url FROM mailboxes WHERE url IS NOT NULL")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .map_err(sql_err)?;
    let mut ids = Vec::new();
    for row in rows {
        let (id, url) = row.map_err(sql_err)?;
        let decoded = decode_mailbox_url(&url);
        if decoded.eq_ignore_ascii_case(requested) || url.eq_ignore_ascii_case(requested) {
            ids.push(id);
            if ids.len() >= MAX_MAILBOXES {
                break;
            }
        }
    }
    Ok(ids)
}

pub(crate) fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(sql_err)?;
    let mut cols = HashSet::new();
    for col in rows {
        cols.insert(col.map_err(sql_err)?.to_ascii_lowercase());
    }
    Ok(cols)
}

pub(crate) fn format_sender(name: &str, addr: &str) -> String {
    let clean_name = sanitize_single_line(name, 128);
    let clean_addr = sanitize_single_line(addr, 128);
    match (clean_name.is_empty(), clean_addr.is_empty()) {
        (false, false) => format!("{clean_name} <{clean_addr}>"),
        (true, false) => clean_addr,
        (false, true) => clean_name,
        (true, true) => String::new(),
    }
}

pub(crate) fn like_contains(needle: &str) -> String {
    let mut escaped = String::with_capacity(needle.len() + 2);
    escaped.push('%');
    for ch in needle.to_lowercase().chars() {
        if matches!(ch, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped.push('%');
    escaped
}

pub(crate) fn parse_since_epoch(raw: &str) -> Result<i64> {
    let date = NaiveDate::parse_from_str(raw, "%Y-%m-%d").map_err(|_| {
        FolioError::InvalidArgument(format!(
            "invalid 'since' date '{raw}' (expected YYYY-MM-DD)"
        ))
    })?;
    let dt = date
        .and_hms_opt(0, 0, 0)
        .ok_or_else(|| FolioError::InvalidArgument(format!("invalid 'since' date '{raw}'")))?;
    Ok(dt.and_utc().timestamp())
}

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn sql_err(err: rusqlite::Error) -> FolioError {
    FolioError::Backend(format!(
        "Mail.app Envelope Index query failed: {}",
        sanitize_single_line(&err.to_string(), 200)
    ))
}
