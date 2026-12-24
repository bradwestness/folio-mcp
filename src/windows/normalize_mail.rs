//! Cross-platform normalization, filtering, sanitization, and bounded `EntryID` caching
//! for Windows Classic Outlook COM Mail folders and messages.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{LazyLock, Mutex};

use chrono::{DateTime, NaiveDate, Utc};

use crate::config::HARD_MAX_RESULTS;
use crate::error::{FolioError, Result};
use crate::mail::mime::MailSearchQuery;
use crate::model::{AttachmentMeta, MailboxSummary, MessageDetail, MessageSummary};
use crate::sanitize::{html_to_plain_text, sanitize_single_line, sanitize_text};
use crate::windows::{MAX_OUTLOOK_MAILBOXES, entry_id_to_uid};

/// Maximum `(mailbox_lower, uid) -> EntryID` mappings kept in memory for O(1) `read_message`.
const MAX_ENTRY_ID_CACHE: usize = 4_096;
const MAX_SUBJECT_CHARS: usize = 512;
const MAX_ADDR_CHARS: usize = 256;
const MAX_RECIPIENTS: usize = 64;
const MAX_CATEGORIES: usize = 32;
const MAX_ATTACHMENTS: usize = 64;
const MAX_SNIPPET_CHARS: usize = 240;

static GLOBAL_ENTRY_ID_CACHE: LazyLock<EntryIdCache> = LazyLock::new(EntryIdCache::new);

/// Bounded, thread-safe FIFO cache mapping `(mailbox_lower, uid) -> Outlook EntryID`.
#[derive(Debug, Default)]
pub struct EntryIdCache {
    inner: Mutex<EntryIdCacheInner>,
}

#[derive(Debug, Default)]
struct EntryIdCacheInner {
    map: HashMap<(String, u32), String>,
    order: VecDeque<(String, u32)>,
}

impl EntryIdCache {
    /// Creates an empty bounded `EntryID` cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `(mailbox, uid) -> entry_id`, evicting the oldest entry once capacity is reached.
    pub fn insert(&self, mailbox: &str, uid: u32, entry_id: String) {
        self.insert_with_cap(mailbox, uid, entry_id, MAX_ENTRY_ID_CACHE);
    }

    /// Inserts with an explicit capacity ceiling (used by unit tests to verify eviction).
    pub fn insert_with_cap(&self, mailbox: &str, uid: u32, entry_id: String, cap: usize) {
        if cap == 0 || entry_id.is_empty() {
            return;
        }
        let key = (mailbox.trim().to_ascii_lowercase(), uid);
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if let Some(existing) = guard.map.get_mut(&key) {
            *existing = entry_id;
            return;
        }
        while guard.map.len() >= cap {
            if let Some(evicted) = guard.order.pop_front() {
                guard.map.remove(&evicted);
            } else {
                break;
            }
        }
        guard.order.push_back(key.clone());
        guard.map.insert(key, entry_id);
    }

    /// Looks up a previously cached `EntryID` for `(mailbox, uid)`.
    #[must_use]
    pub fn get(&self, mailbox: &str, uid: u32) -> Option<String> {
        let key = (mailbox.trim().to_ascii_lowercase(), uid);
        let Ok(guard) = self.inner.lock() else {
            return None;
        };
        guard.map.get(&key).cloned()
    }
}

/// Returns the process-wide bounded `EntryID` cache shared across Outlook COM calls.
#[must_use]
pub fn global_entry_id_cache() -> &'static EntryIdCache {
    &GLOBAL_ENTRY_ID_CACHE
}

/// Raw mail folder extracted from Outlook COM `MAPIFolder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOlkFolder {
    /// Folder `EntryID`.
    pub entry_id: String,
    /// Display path (e.g. `Inbox`, `Archive/2026`).
    pub path: String,
}

/// Raw attachment metadata extracted from Outlook COM `Attachment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOlkAttachment {
    /// Display or file name.
    pub filename: Option<String>,
    /// Attachment size in bytes.
    pub size_bytes: usize,
}

/// Raw mail message extracted from Outlook COM `MailItem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOlkMessage {
    /// Outlook MAPI `EntryID`.
    pub entry_id: String,
    /// Mailbox path containing this message.
    pub mailbox: String,
    /// Message `Subject`.
    pub subject: String,
    /// Sender display name (`SenderName`).
    pub sender_name: String,
    /// Sender SMTP or Exchange email (`SenderEmailAddress`).
    pub sender_email: String,
    /// Primary `To` recipients.
    pub to: Vec<String>,
    /// `CC` recipients.
    pub cc: Vec<String>,
    /// Received timestamp in UTC if parseable.
    pub received_utc: Option<DateTime<Utc>>,
    /// Whether `MailItem.UnRead` is `true`.
    pub unread: bool,
    /// Whether the item is flagged (`FlagIcon != 0` or `IsMarkedAsTask`).
    pub flagged: bool,
    /// Outlook `ConversationID` for thread grouping.
    pub conversation_id: Option<String>,
    /// Outlook `Categories` (comma- or semicolon-delimited labels).
    pub categories: Vec<String>,
    /// Plain-text `Body` when fetched.
    pub body_text: Option<String>,
    /// HTML `HTMLBody` when fetched.
    pub html_body: Option<String>,
    /// Attachment metadata list.
    pub attachments: Vec<RawOlkAttachment>,
}

/// Normalizes, deduplicates, sorts, and bounds Outlook mail folders into [`MailboxSummary`] entries.
#[must_use]
pub fn normalize_mailboxes(raw: Vec<RawOlkFolder>) -> Vec<MailboxSummary> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for folder in raw {
        let name = sanitize_single_line(&folder.path, 256);
        if name.is_empty() || !seen.insert(name.to_ascii_lowercase()) {
            continue;
        }
        out.push(MailboxSummary {
            name,
            delimiter: Some("/".to_string()),
            attributes: Vec::new(),
        });
        if out.len() >= MAX_OUTLOOK_MAILBOXES {
            break;
        }
    }
    out.sort_by_key(|a| a.name.to_ascii_lowercase());
    out
}

/// Validates a `since` `YYYY-MM-DD` date filter and returns its UTC midnight timestamp.
pub fn parse_since_date(since: &str) -> Result<DateTime<Utc>> {
    let trimmed = since.trim();
    let date = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").map_err(|_| {
        FolioError::InvalidArgument(format!(
            "invalid 'since' date '{since}': expected YYYY-MM-DD"
        ))
    })?;
    let naive = date
        .and_hms_opt(0, 0, 0)
        .ok_or_else(|| FolioError::InvalidArgument(format!("invalid 'since' date '{since}'")))?;
    Ok(naive.and_utc())
}

/// Filters, sorts (newest first), sanitizes, and bounds Outlook messages matching `query`.
pub fn normalize_messages_search(
    raw: Vec<RawOlkMessage>,
    query: &MailSearchQuery,
    limit: usize,
) -> Result<Vec<MessageSummary>> {
    let since_dt = query
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_since_date)
        .transpose()?;
    let effective_limit = limit.min(HARD_MAX_RESULTS);
    if effective_limit == 0 {
        return Ok(Vec::new());
    }

    let from_needle = clean_needle(query.from.as_deref());
    let subject_needle = clean_needle(query.subject.as_deref());
    let query_needle = clean_needle(query.query.as_deref());

    let mut matched: Vec<(i64, u32, MessageSummary)> = Vec::new();
    for msg in raw {
        if msg.entry_id.trim().is_empty() {
            continue;
        }
        if query.unread_only && !msg.unread {
            continue;
        }
        if let Some(min_dt) = since_dt
            && msg.received_utc.is_none_or(|dt| dt < min_dt)
        {
            continue;
        }

        let summary = build_summary(&msg);
        if let Some(ref needle) = from_needle
            && !summary.from.to_ascii_lowercase().contains(needle)
        {
            continue;
        }
        if let Some(ref needle) = subject_needle
            && !summary.subject.to_ascii_lowercase().contains(needle)
        {
            continue;
        }
        if let Some(ref needle) = query_needle {
            let body_hit = msg
                .body_text
                .as_deref()
                .is_some_and(|b| b.to_ascii_lowercase().contains(needle));
            let header_hit = summary.subject.to_ascii_lowercase().contains(needle)
                || summary.from.to_ascii_lowercase().contains(needle)
                || summary
                    .snippet
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(needle));
            if !header_hit && !body_hit {
                continue;
            }
        }

        let sort_ts = msg.received_utc.map_or(i64::MIN, |dt| dt.timestamp());
        let uid = summary.uid;
        matched.push((sort_ts, uid, summary));
    }

    matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    Ok(matched
        .into_iter()
        .take(effective_limit)
        .map(|(_, _, s)| s)
        .collect())
}

/// Converts a raw Outlook message into a sanitized [`MessageDetail`], stripping HTML scripts
/// and invisible prompt-injection characters.
#[must_use]
pub fn normalize_message_detail(raw: &RawOlkMessage, max_body_chars: usize) -> MessageDetail {
    let summary = build_summary(raw);
    let cc = sanitize_list(&raw.cc, MAX_RECIPIENTS, MAX_ADDR_CHARS);

    let plain = raw
        .body_text
        .as_deref()
        .map(|s| sanitize_text(s, max_body_chars))
        .filter(|s| !s.is_empty());
    let body_text = match plain {
        Some(text) => text,
        None => raw
            .html_body
            .as_deref()
            .map_or_default(|html| sanitize_text(&html_to_plain_text(html), max_body_chars)),
    };

    let attachments = raw
        .attachments
        .iter()
        .take(MAX_ATTACHMENTS)
        .map(|att| {
            let filename = att
                .filename
                .as_deref()
                .map(|f| sanitize_single_line(f, 256))
                .filter(|f| !f.is_empty());
            AttachmentMeta {
                filename,
                content_type: "application/octet-stream".to_string(),
                size_bytes: att.size_bytes,
            }
        })
        .collect();

    MessageDetail {
        summary,
        cc,
        in_reply_to: None,
        body_text,
        attachments,
    }
}

/// Returns `true` when an Outlook item's `ConversationID` matches `target_thread_id`
/// (trimmed, ASCII case-insensitive).
#[must_use]
pub fn conversation_id_matches(candidate: Option<&str>, target_thread_id: &str) -> bool {
    let target = target_thread_id.trim();
    !target.is_empty() && candidate.is_some_and(|cid| cid.trim().eq_ignore_ascii_case(target))
}

/// Filters Outlook messages belonging to `thread_id` (`ConversationID`), sorts chronologically
/// ascending, and returns sanitized [`MessageDetail`] entries.
#[must_use]
pub fn normalize_thread_messages(
    raw: Vec<RawOlkMessage>,
    thread_id: &str,
    limit: usize,
    max_body_chars: usize,
) -> Vec<MessageDetail> {
    let target = thread_id.trim();
    let effective_limit = limit.min(HARD_MAX_RESULTS);
    if target.is_empty() || effective_limit == 0 {
        return Vec::new();
    }

    let mut matched: Vec<(i64, u32, MessageDetail)> = raw
        .into_iter()
        .filter(|m| {
            !m.entry_id.trim().is_empty()
                && conversation_id_matches(m.conversation_id.as_deref(), target)
        })
        .map(|m| {
            let ts = m.received_utc.map_or(i64::MAX, |dt| dt.timestamp());
            let detail = normalize_message_detail(&m, max_body_chars);
            let uid = detail.summary.uid;
            (ts, uid, detail)
        })
        .collect();

    matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    matched
        .into_iter()
        .take(effective_limit)
        .map(|(_, _, d)| d)
        .collect()
}

fn build_summary(msg: &RawOlkMessage) -> MessageSummary {
    let mailbox = sanitize_single_line(&msg.mailbox, 256);
    let uid = entry_id_to_uid(msg.entry_id.trim());
    let subject = sanitize_single_line(&msg.subject, MAX_SUBJECT_CHARS);
    let from = format_sender(&msg.sender_name, &msg.sender_email);
    let to = sanitize_list(&msg.to, MAX_RECIPIENTS, MAX_ADDR_CHARS);
    let date = msg.received_utc.map(|dt| dt.to_rfc3339());
    let mut flags = Vec::new();
    if !msg.unread {
        flags.push("\\Seen".to_string());
    }
    if msg.flagged {
        flags.push("\\Flagged".to_string());
    }
    let labels = sanitize_list(&msg.categories, MAX_CATEGORIES, 128);
    let thread_id = msg
        .conversation_id
        .as_deref()
        .map(|s| sanitize_single_line(s, 128))
        .filter(|s| !s.is_empty());
    let snippet = msg
        .body_text
        .as_deref()
        .map(|s| sanitize_single_line(s, MAX_SNIPPET_CHARS))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            msg.html_body
                .as_deref()
                .map(html_to_plain_text)
                .map(|s| sanitize_single_line(&s, MAX_SNIPPET_CHARS))
                .filter(|s| !s.is_empty())
        });

    MessageSummary {
        mailbox,
        uid,
        message_id: None,
        thread_id,
        subject,
        from,
        to,
        date,
        flags,
        labels,
        snippet,
    }
}

fn format_sender(name: &str, email: &str) -> String {
    let clean_name = sanitize_single_line(name, MAX_ADDR_CHARS);
    let clean_email = sanitize_single_line(email, MAX_ADDR_CHARS);
    match (clean_name.is_empty(), clean_email.is_empty()) {
        (true, true) => String::new(),
        (true, false) => clean_email,
        (false, true) => clean_name,
        (false, false) => {
            if clean_name.eq_ignore_ascii_case(&clean_email) {
                clean_email
            } else {
                sanitize_single_line(&format!("{clean_name} <{clean_email}>"), MAX_ADDR_CHARS)
            }
        }
    }
}

fn sanitize_list(items: &[String], max_items: usize, max_chars: usize) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in items {
        let clean = sanitize_single_line(raw, max_chars);
        if !clean.is_empty() && seen.insert(clean.to_ascii_lowercase()) {
            out.push(clean);
            if out.len() >= max_items {
                break;
            }
        }
    }
    out
}

fn clean_needle(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}
