//! Read-only Apple Mail.app `Envelope Index` (SQLite) + `.emlx` message reader.
//!
//! Never modifies Mail.app's database or files: opens SQLite strictly with
//! `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`, and reads `.emlx` bodies only
//! inside the canonicalized Mail.app version directory.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, types::Value as SqlValue};

use crate::config::HARD_MAX_RESULTS;
use crate::error::{FolioError, Result};
use crate::macos::emlx::{
    decode_mailbox_url, find_latest_mail_version_dir, locate_emlx_files, read_emlx_mime,
};
use crate::macos::mail_app_sql::{
    EnvelopeRow, EnvelopeSchema, MAX_MAILBOXES, like_contains, load_recipients,
    matching_mailbox_ids, parse_since_epoch, query_message_rows, sql_err,
};
use crate::mail::mime::{MailSearchQuery, parse_message_detail};
use crate::model::{MailboxSummary, MessageDetail, MessageSummary};
use crate::sanitize::sanitize_text;

const MAIL_APP_TIMEOUT: Duration = Duration::from_secs(15);
/// Deadline for `.emlx` filesystem walks, strictly shorter than [`MAIL_APP_TIMEOUT`] so
/// blocking worker threads finish cleanly before the outer Tokio timeout fires.
const MAIL_APP_WALK_DEADLINE: Duration = Duration::from_secs(12);
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(3);

/// Read-only handle to a macOS Mail.app `V<N>` directory and its `Envelope Index` database.
#[derive(Debug, Clone)]
pub struct MailAppStore {
    mail_root: PathBuf,
    index_path: PathBuf,
}

impl MailAppStore {
    /// Discovers the default macOS Mail.app store under `~/Library/Mail/V<N>`.
    pub fn discover_default() -> Result<Self> {
        let home = dirs::home_dir().ok_or_else(|| {
            FolioError::Backend("unable to determine home directory for Mail.app".into())
        })?;
        let mail_base = home.join("Library").join("Mail");
        let version_dir = find_latest_mail_version_dir(&mail_base).ok_or_else(|| {
            FolioError::Backend(
                "Apple Mail.app Envelope Index not found under ~/Library/Mail/V* \
                 (grant Full Disk Access to your terminal/MCP host if Mail.app is configured)"
                    .into(),
            )
        })?;
        Self::from_root(version_dir)
    }

    /// Creates a read-only handle targeting a specific Mail.app `V<N>` directory.
    pub fn from_root(mail_root: PathBuf) -> Result<Self> {
        let index_path = mail_root.join("MailData").join("Envelope Index");
        let meta = std::fs::symlink_metadata(&index_path).map_err(|err| {
            FolioError::Backend(format!(
                "cannot access Mail.app Envelope Index (check Full Disk Access permissions): {err}"
            ))
        })?;
        if !meta.is_file() {
            return Err(FolioError::Backend(
                "Mail.app Envelope Index path is not a regular file".into(),
            ));
        }
        Ok(Self {
            mail_root,
            index_path,
        })
    }

    /// Returns the discovered `Envelope Index` path for diagnostics.
    #[must_use]
    pub fn index_path(&self) -> &Path {
        &self.index_path
    }

    /// Lists mailboxes discovered in Mail.app's `Envelope Index`.
    pub async fn list_mailboxes(&self) -> Result<Vec<MailboxSummary>> {
        let store = self.clone();
        run_blocking("list_mailboxes", move || store.list_mailboxes_sync()).await
    }

    /// Searches messages in Mail.app's `Envelope Index` (read-only).
    pub async fn search_messages(
        &self,
        query: &MailSearchQuery,
        limit: usize,
    ) -> Result<Vec<MessageSummary>> {
        let store = self.clone();
        let query = query.clone();
        run_blocking("search_messages", move || {
            store.search_messages_sync(&query, limit)
        })
        .await
    }

    /// Reads a single message by SQLite `ROWID` (`uid`), hydrating the RFC 5322 body from
    /// its local `.emlx` file when available.
    pub async fn read_message(
        &self,
        mailbox: &str,
        uid: u32,
        max_body_chars: usize,
    ) -> Result<MessageDetail> {
        let store = self.clone();
        let mailbox = mailbox.to_string();
        run_blocking("read_message", move || {
            store.read_message_sync(&mailbox, uid, max_body_chars)
        })
        .await
    }

    /// Reads all messages sharing a Mail.app `conversation_id` (`thread_id`) in chronological order.
    pub async fn read_thread(
        &self,
        thread_id: &str,
        limit: usize,
        max_body_chars: usize,
    ) -> Result<Vec<MessageDetail>> {
        let store = self.clone();
        let thread_id = thread_id.to_string();
        run_blocking("read_thread", move || {
            store.read_thread_sync(&thread_id, limit, max_body_chars)
        })
        .await
    }

    fn open_readonly(&self) -> Result<Connection> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&self.index_path, flags).map_err(|err| {
            FolioError::Backend(format!(
                "failed to open Mail.app Envelope Index read-only: {err}"
            ))
        })?;
        conn.busy_timeout(SQLITE_BUSY_TIMEOUT).map_err(|err| {
            FolioError::Backend(format!("failed to set SQLite busy timeout: {err}"))
        })?;
        conn.pragma_update(None, "query_only", "ON")
            .map_err(|err| {
                FolioError::Backend(format!("failed to enable SQLite query_only mode: {err}"))
            })?;
        Ok(conn)
    }

    fn list_mailboxes_sync(&self) -> Result<Vec<MailboxSummary>> {
        let conn = self.open_readonly()?;
        let mut stmt = conn
            .prepare("SELECT url FROM mailboxes WHERE url IS NOT NULL ORDER BY url ASC")
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(sql_err)?;

        let mut seen = HashSet::new();
        let mut mailboxes = Vec::new();
        for row in rows {
            if mailboxes.len() >= MAX_MAILBOXES {
                break;
            }
            let raw_url = row.map_err(sql_err)?;
            let name = decode_mailbox_url(&raw_url);
            if name.is_empty() || !seen.insert(name.to_ascii_lowercase()) {
                continue;
            }
            mailboxes.push(MailboxSummary {
                name,
                delimiter: Some("/".to_string()),
                attributes: Vec::new(),
            });
        }
        Ok(mailboxes)
    }

    fn search_messages_sync(
        &self,
        query: &MailSearchQuery,
        limit: usize,
    ) -> Result<Vec<MessageSummary>> {
        let effective_limit = limit.min(HARD_MAX_RESULTS);
        if effective_limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.open_readonly()?;
        let schema = EnvelopeSchema::detect(&conn)?;
        let Some((where_clause, mut params)) = build_search_filters(&conn, &schema, query)? else {
            return Ok(Vec::new());
        };
        let sql = format!(
            "{} {where_clause} ORDER BY COALESCE(m.date_received, 0) DESC, m.ROWID DESC LIMIT ?",
            schema.base_select_sql()
        );
        params.push(SqlValue::Integer(
            i64::try_from(effective_limit).unwrap_or(100),
        ));

        let rows = query_message_rows(&conn, &sql, &params)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let (to, _) = load_recipients(&conn, row.rowid, schema.has_recipients)?;
            out.push(row.into_summary(to));
        }
        Ok(out)
    }

    fn read_message_sync(
        &self,
        mailbox: &str,
        uid: u32,
        max_body_chars: usize,
    ) -> Result<MessageDetail> {
        let conn = self.open_readonly()?;
        let schema = EnvelopeSchema::detect(&conn)?;
        let mut sql = format!("{} WHERE m.ROWID = ?", schema.base_select_sql());
        if schema.has_deleted {
            sql.push_str(" AND COALESCE(m.deleted, 0) = 0");
        }
        let params = vec![SqlValue::Integer(i64::from(uid))];
        let mut rows = query_message_rows(&conn, &sql, &params)?;
        let Some(row) = rows.pop() else {
            return Err(FolioError::InvalidArgument(format!(
                "Mail.app message UID {uid} not found"
            )));
        };

        let target_mb = mailbox.trim();
        let row_mb = decode_mailbox_url(&row.mailbox_url);
        if !target_mb.is_empty()
            && !target_mb.eq_ignore_ascii_case("INBOX")
            && !row_mb.eq_ignore_ascii_case(target_mb)
        {
            return Err(FolioError::InvalidArgument(format!(
                "Mail.app message UID {uid} does not belong to mailbox '{target_mb}'"
            )));
        }

        let deadline = Instant::now() + MAIL_APP_WALK_DEADLINE;
        let emlx_path = u64::try_from(row.rowid)
            .ok()
            .filter(|&id| id > 0)
            .and_then(|id| locate_emlx_files(&self.mail_root, &[id], Some(deadline)).remove(&id));
        self.hydrate_message_detail(
            &conn,
            row,
            emlx_path.as_deref(),
            schema.has_recipients,
            max_body_chars,
        )
    }

    fn read_thread_sync(
        &self,
        thread_id: &str,
        limit: usize,
        max_body_chars: usize,
    ) -> Result<Vec<MessageDetail>> {
        let effective_limit = limit.min(HARD_MAX_RESULTS);
        if effective_limit == 0 {
            return Ok(Vec::new());
        }
        let conv_id: i64 = thread_id.trim().parse().map_err(|_| {
            FolioError::InvalidArgument(format!(
                "Mail.app thread_id must be a numeric conversation_id (got '{thread_id}')"
            ))
        })?;
        let conn = self.open_readonly()?;
        let schema = EnvelopeSchema::detect(&conn)?;
        if !schema.has_conversation_id {
            return Err(FolioError::UnsupportedCapability {
                account: crate::macos::MACOS_MAIL_APP_ACCOUNT_ID.to_string(),
                capability: "thread lookup (conversation_id column absent)",
            });
        }

        let mut sql = format!("{} WHERE m.conversation_id = ?", schema.base_select_sql());
        if schema.has_deleted {
            sql.push_str(" AND COALESCE(m.deleted, 0) = 0");
        }
        sql.push_str(" ORDER BY COALESCE(m.date_received, 0) ASC, m.ROWID ASC LIMIT ?");
        let params = vec![
            SqlValue::Integer(conv_id),
            SqlValue::Integer(i64::try_from(effective_limit).unwrap_or(100)),
        ];
        let rows = query_message_rows(&conn, &sql, &params)?;
        let rowids: Vec<u64> = rows
            .iter()
            .filter_map(|r| u64::try_from(r.rowid).ok().filter(|&id| id > 0))
            .collect();
        let deadline = Instant::now() + MAIL_APP_WALK_DEADLINE;
        let emlx_paths = locate_emlx_files(&self.mail_root, &rowids, Some(deadline));

        let mut details = Vec::with_capacity(rows.len());
        for row in rows {
            let emlx_path = u64::try_from(row.rowid)
                .ok()
                .and_then(|id| emlx_paths.get(&id).map(PathBuf::as_path));
            details.push(self.hydrate_message_detail(
                &conn,
                row,
                emlx_path,
                schema.has_recipients,
                max_body_chars,
            )?);
        }
        Ok(details)
    }

    fn hydrate_message_detail(
        &self,
        conn: &Connection,
        row: EnvelopeRow,
        emlx_path: Option<&Path>,
        has_recipients: bool,
        max_body_chars: usize,
    ) -> Result<MessageDetail> {
        let mailbox = decode_mailbox_url(&row.mailbox_url);
        let uid = u32::try_from(row.rowid).unwrap_or(u32::MAX);
        let flags = row.imap_flags();
        let thread_id = row.conversation_id.map(|c| c.to_string());

        if let Some(path) = emlx_path
            && let Ok(mime_bytes) = read_emlx_mime(path, &self.mail_root)
        {
            return Ok(parse_message_detail(
                &mailbox,
                uid,
                &mime_bytes,
                flags,
                thread_id,
                Vec::new(),
                max_body_chars,
            ));
        }

        let (to, cc) = load_recipients(conn, row.rowid, has_recipients)?;
        let fallback_body = row
            .summary_snippet
            .as_deref()
            .map(|s| sanitize_text(s, max_body_chars))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                "(local .emlx message file not cached on disk; metadata loaded from Envelope Index)"
                    .to_string()
            });
        Ok(MessageDetail {
            summary: row.into_summary(to),
            cc,
            in_reply_to: None,
            body_text: fallback_body,
            attachments: Vec::new(),
        })
    }
}

/// Builds parameterized `WHERE` clause and bind values; returns `Ok(None)` if an explicit
/// mailbox filter matches zero mailboxes.
fn build_search_filters(
    conn: &Connection,
    schema: &EnvelopeSchema,
    query: &MailSearchQuery,
) -> Result<Option<(String, Vec<SqlValue>)>> {
    let mut conditions = Vec::new();
    let mut params: Vec<SqlValue> = Vec::new();

    if schema.has_deleted {
        conditions.push("COALESCE(m.deleted, 0) = 0".to_string());
    }
    if let Some(mb) = query
        .mailbox
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let ids = matching_mailbox_ids(conn, mb)?;
        if ids.is_empty() {
            return Ok(None);
        }
        let placeholders = vec!["?"; ids.len()].join(", ");
        conditions.push(format!("m.mailbox IN ({placeholders})"));
        params.extend(ids.into_iter().map(SqlValue::Integer));
    }
    if let Some(from) = query
        .from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let pat = like_contains(from);
        conditions.push(
            "(LOWER(COALESCE(a.address, '')) LIKE ? ESCAPE '\\' \
              OR LOWER(COALESCE(a.comment, '')) LIKE ? ESCAPE '\\')"
                .to_string(),
        );
        params.push(SqlValue::Text(pat.clone()));
        params.push(SqlValue::Text(pat));
    }
    if let Some(subj) = query
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let pat = like_contains(subj);
        conditions.push(format!(
            "LOWER(COALESCE(s.{}, '')) LIKE ? ESCAPE '\\'",
            schema.subject_col
        ));
        params.push(SqlValue::Text(pat));
    }
    if let Some(free) = query
        .query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let pat = like_contains(free);
        let extra = if schema.has_summaries {
            " OR LOWER(COALESCE(sm.summary, '')) LIKE ? ESCAPE '\\'"
        } else {
            ""
        };
        conditions.push(format!(
            "(LOWER(COALESCE(s.{}, '')) LIKE ? ESCAPE '\\' \
              OR LOWER(COALESCE(a.address, '')) LIKE ? ESCAPE '\\' \
              OR LOWER(COALESCE(a.comment, '')) LIKE ? ESCAPE '\\'{extra})",
            schema.subject_col
        ));
        let count = if schema.has_summaries { 4 } else { 3 };
        for _ in 0..count {
            params.push(SqlValue::Text(pat.clone()));
        }
    }
    if let Some(since) = query
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let ts = parse_since_epoch(since)?;
        conditions.push("COALESCE(m.date_received, 0) >= ?".to_string());
        params.push(SqlValue::Integer(ts));
    }
    if query.unread_only && schema.has_read {
        conditions.push("COALESCE(m.read, 0) = 0".to_string());
    }

    let where_clause = if conditions.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conditions.join(" AND "))
    };
    Ok(Some((where_clause, params)))
}

async fn run_blocking<T, F>(stage: &str, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let handle = tokio::task::spawn_blocking(f);
    tokio::time::timeout(MAIL_APP_TIMEOUT, handle)
        .await
        .map_err(|_| {
            FolioError::Backend(format!(
                "Mail.app {stage} timed out after {}s",
                MAIL_APP_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|err| FolioError::Backend(format!("Mail.app {stage} worker panicked: {err}")))?
}
