//! Windows Classic Outlook COM backend (`Outlook.Application` late-bound `IDispatch`).
//!
//! Pure normalization, filtering, OLE Automation `VT_DATE` conversion, `olk:` identifier
//! validation, and deterministic `EntryID -> u32` UID mapping compile and are verified on
//! Linux, macOS, and Windows; only the thin Win32 COM STA `IDispatch` adapter (`dispatch`,
//! `outlook`) is compiled on Windows.

#[cfg(target_os = "windows")]
pub mod dispatch;
pub mod normalize_calendar;
pub mod normalize_contacts_tasks;
pub mod normalize_mail;
#[cfg(target_os = "windows")]
pub mod outlook;
#[cfg(target_os = "windows")]
mod outlook_extract;
#[cfg(target_os = "windows")]
pub mod outlook_query;

use std::collections::{HashSet, VecDeque};

use chrono::{DateTime, Duration, Local, NaiveDate, NaiveDateTime, TimeZone, Utc};
use sha2::{Digest, Sha256};

use crate::model::{AccountCapabilities, AccountSource, AccountSummary};

/// Account ID exposed for the optional read-only Windows Classic Outlook COM backend.
pub const WINDOWS_OUTLOOK_ACCOUNT_ID: &str = "windows_outlook";

/// Prefix used on `CalendarSummary.id` and `TaskListSummary.id` values served by Outlook COM.
pub const OLK_ID_PREFIX: &str = "olk:";

/// Maximum length in bytes of a sanitized `olk:` folder identifier.
pub const MAX_OLK_ID_BYTES: usize = 256;

/// Maximum number of mail folders collected from Outlook COM.
pub const MAX_OUTLOOK_MAILBOXES: usize = 256;

/// Maximum total Outlook folders inspected across all stores in a single discovery walk.
pub const MAX_OUTLOOK_FOLDERS_VISITED: usize = 1_024;

/// Maximum folder nesting depth traversed during Outlook folder discovery.
pub const MAX_OUTLOOK_FOLDER_DEPTH: usize = 6;

/// Maximum direct subfolders inspected per Outlook folder node.
pub const MAX_OUTLOOK_SUBFOLDERS_PER_NODE: usize = 128;

/// Maximum top-level MAPI stores inspected during Outlook folder discovery.
pub const MAX_OUTLOOK_ROOT_STORES: usize = 32;

/// Maximum number of mail items scanned per Outlook COM query.
pub const MAX_OUTLOOK_MESSAGES: usize = 1_000;

/// Maximum number of calendar events collected from Outlook COM.
pub const MAX_OUTLOOK_EVENTS: usize = 1_000;

/// Maximum number of contacts collected from Outlook COM.
pub const MAX_OUTLOOK_CONTACTS: usize = 2_000;

/// Maximum number of tasks collected from Outlook COM.
pub const MAX_OUTLOOK_TASKS: usize = 1_000;

/// Maximum COM `Item(idx)` probes across calendar folders per Outlook query.
pub const MAX_OUTLOOK_EVENT_SCAN: usize = MAX_OUTLOOK_EVENTS * 4;

/// Maximum COM `Item(idx)` probes across contact folders per Outlook query.
pub const MAX_OUTLOOK_CONTACT_SCAN: usize = MAX_OUTLOOK_CONTACTS * 2;

/// Maximum COM `Item(idx)` probes across task folders per Outlook query.
pub const MAX_OUTLOOK_TASK_SCAN: usize = MAX_OUTLOOK_TASKS * 4;

/// Outlook MAPI/OOM "no date" sentinel (`4501-01-01` ≈ `949998.0` in OLE Automation days).
const OUTLOOK_NONE_DATE_THRESHOLD: f64 = 949_000.0;

/// Earliest accepted OLE Automation date (`1601-01-01`, standard Windows FILETIME epoch).
const MIN_OLE_DATE: f64 = -109_205.0;

/// Latest accepted OLE Automation date (`2900-01-01`).
const MAX_OLE_DATE: f64 = 365_244.0;

/// Seconds in one nominal OLE Automation day.
const SECS_PER_DAY: f64 = 86_400.0;

/// Non-destructive availability status for Classic Outlook COM on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsOutlookStatus {
    /// `Outlook.Application` `ProgID` is registered on this machine.
    Available,
    /// `Outlook.Application` `ProgID` is not registered (Classic Outlook is not installed).
    NotInstalled,
    /// COM probe failed with a sanitized error description.
    Unavailable(String),
}

impl WindowsOutlookStatus {
    /// Returns `true` if Classic Outlook COM is registered and queryable.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }

    /// Returns a concise human-readable label for `folio-mcp doctor`.
    #[must_use]
    pub fn doctor_label(&self) -> String {
        match self {
            Self::Available => "Available (Outlook.Application registered)".to_string(),
            Self::NotInstalled => {
                "Not installed (Outlook.Application COM ProgID not found)".to_string()
            }
            Self::Unavailable(msg) => format!("Unavailable ({msg})"),
        }
    }
}

/// Builds the public [`AccountSummary`] for the optional read-only `windows_outlook` backend.
#[must_use]
pub fn outlook_account_summary() -> AccountSummary {
    AccountSummary {
        id: WINDOWS_OUTLOOK_ACCOUNT_ID.to_string(),
        name: "Windows Classic Outlook (Local Read-Only COM)".to_string(),
        provider: "outlook_com".to_string(),
        email: None,
        source: AccountSource::WindowsOutlook,
        attention_needed: false,
        capabilities: AccountCapabilities {
            mail: true,
            calendar: true,
            contacts: true,
            tasks: true,
        },
    }
}

/// Formats an Outlook folder `EntryID` with the `olk:` prefix.
#[must_use]
pub fn format_olk_id(raw_id: &str) -> String {
    format!("{OLK_ID_PREFIX}{raw_id}")
}

/// Returns `true` if `raw` begins with `olk:` (ASCII case-insensitive after trimming).
#[must_use]
pub fn has_olk_id_prefix(raw: &str) -> bool {
    raw.trim()
        .get(..OLK_ID_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(OLK_ID_PREFIX))
}

/// Parses an explicit `olk:<identifier>` string, returning the validated raw Outlook folder ID.
///
/// Rejects empty IDs, oversized IDs, surrounding whitespace, and control characters.
#[must_use]
pub fn parse_olk_id(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if !has_olk_id_prefix(trimmed) {
        return None;
    }
    let id = &trimmed[OLK_ID_PREFIX.len()..];
    if id.is_empty()
        || id.len() > MAX_OLK_ID_BYTES
        || id != id.trim()
        || id.chars().any(char::is_control)
    {
        return None;
    }
    Some(id)
}

/// Deterministically maps an Outlook MAPI `EntryID` string to a non-zero `u32` UID suitable
/// for MCP `read_message` calls.
#[must_use]
pub fn entry_id_to_uid(entry_id: &str) -> u32 {
    let digest = Sha256::digest(entry_id.as_bytes());
    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    if raw == 0 { 1 } else { raw }
}

/// Converts a Windows OLE Automation `VT_DATE` (`f64`, days since `1899-12-30 00:00:00`)
/// into a [`NaiveDateTime`], returning `None` for non-finite values, out-of-range dates,
/// or Outlook's `4501-01-01` "no date" sentinel.
#[must_use]
pub fn ole_date_to_naive(ole_date: f64) -> Option<NaiveDateTime> {
    if !ole_date.is_finite()
        || ole_date >= OUTLOOK_NONE_DATE_THRESHOLD
        || !(MIN_OLE_DATE..=MAX_OLE_DATE).contains(&ole_date)
    {
        return None;
    }
    let epoch = NaiveDate::from_ymd_opt(1899, 12, 30)?.and_hms_opt(0, 0, 0)?;
    let whole_days_f = ole_date.trunc();
    // OLE Automation fractional part is always a positive time-of-day offset even for negative dates.
    let frac_day = ole_date.fract().abs();
    #[allow(clippy::cast_possible_truncation)]
    let whole_days = whole_days_f as i64;
    #[allow(clippy::cast_possible_truncation)]
    let secs = (frac_day * SECS_PER_DAY).round() as i64;
    epoch
        .checked_add_signed(Duration::days(whole_days))?
        .checked_add_signed(Duration::seconds(secs))
}

/// Converts a UTC OLE Automation `VT_DATE` (such as Outlook `AppointmentItem.StartUTC` / `EndUTC`)
/// into a [`DateTime<Utc>`].
#[must_use]
pub fn ole_date_to_utc(ole_date: f64) -> Option<DateTime<Utc>> {
    ole_date_to_naive(ole_date).map(|dt| dt.and_utc())
}

/// Converts a local-time OLE Automation `VT_DATE` (such as Outlook `MailItem.ReceivedTime` or
/// `TaskItem.DateCompleted`) into a [`DateTime<Utc>`], falling back safely to UTC if the local
/// wall-clock time falls in a DST gap.
#[must_use]
pub fn ole_local_date_to_utc(ole_date: f64) -> Option<DateTime<Utc>> {
    let naive = ole_date_to_naive(ole_date)?;
    let local_dt = Local
        .from_local_datetime(&naive)
        .earliest()
        .or_else(|| Local.from_local_datetime(&naive).latest());
    Some(local_dt.map_or_else(|| naive.and_utc(), |dt| dt.to_utc()))
}

/// Converts a [`DateTime<Utc>`] into an OLE Automation `VT_DATE` (`f64`).
#[must_use]
pub fn utc_to_ole_date(dt: DateTime<Utc>) -> f64 {
    let Some(epoch) = NaiveDate::from_ymd_opt(1899, 12, 30).and_then(|d| d.and_hms_opt(0, 0, 0))
    else {
        return 0.0;
    };
    let delta = dt.naive_utc().signed_duration_since(epoch);
    #[allow(clippy::cast_precision_loss)]
    let secs = delta.num_seconds() as f64;
    secs / SECS_PER_DAY
}

/// Formats an Outlook `Items.Restrict` Jet filter for calendar events overlapping `[start, end]`,
/// padded by ±24 hours to absorb timezone differences between local OOM evaluation and UTC.
#[must_use]
pub fn format_outlook_restrict_window(start: DateTime<Utc>, end: DateTime<Utc>) -> String {
    let padded_start = start - Duration::hours(24);
    let padded_end = end + Duration::hours(24);
    // Outlook Jet syntax uses invariant US date format `MM/DD/YYYY HH:MM AM/PM`.
    let start_str = padded_start.format("%m/%d/%Y %I:%M %p");
    let end_str = padded_end.format("%m/%d/%Y %I:%M %p");
    format!("[Start] <= '{end_str}' AND [End] >= '{start_str}'")
}

/// Clamps a raw Outlook COM `Items.Count` to the remaining safe scan budget.
///
/// Guards against negative counts and Outlook's `i32::MAX` (`2_147_483_647`) sentinel
/// returned when `IncludeRecurrences = true` is set on a calendar `Items` collection.
#[must_use]
pub fn bounded_outlook_scan_cap(count: i32, max_scan: usize, scanned: usize) -> i32 {
    let remaining = max_scan.saturating_sub(scanned);
    let max_i32 = i32::try_from(remaining).unwrap_or(i32::MAX);
    count.max(0).min(max_i32)
}

/// Tuning ceilings for bounded breadth-first Outlook folder discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderWalkLimits {
    /// Maximum matching folders returned.
    pub max_results: usize,
    /// Maximum total folder probes across all stores and depths.
    pub max_visited: usize,
    /// Maximum folder nesting depth below each store root.
    pub max_depth: usize,
    /// Maximum direct subfolders inspected per parent folder.
    pub max_subfolders_per_node: usize,
}

impl Default for FolderWalkLimits {
    fn default() -> Self {
        Self {
            max_results: MAX_OUTLOOK_MAILBOXES,
            max_visited: MAX_OUTLOOK_FOLDERS_VISITED,
            max_depth: MAX_OUTLOOK_FOLDER_DEPTH,
            max_subfolders_per_node: MAX_OUTLOOK_SUBFOLDERS_PER_NODE,
        }
    }
}

/// Store root descriptor passed to [`walk_outlook_folders_bfs`].
#[derive(Debug, Clone)]
pub struct FolderWalkRoot<H> {
    /// Optional store root `EntryID` (seeded into the cycle guard if non-empty).
    pub entry_id: Option<String>,
    /// Optional store display name.
    pub store_name: Option<String>,
    /// Underlying store root handle.
    pub handle: H,
}

/// Single child folder yielded by a parent's subfolder iterator during [`walk_outlook_folders_bfs`].
#[derive(Debug, Clone)]
pub struct FolderWalkChild<H> {
    /// Folder `EntryID` (may be empty for virtual or broken containers).
    pub entry_id: String,
    /// Folder display name.
    pub name: String,
    /// Outlook `DefaultItemType` (`0`=mail, `1`=appointment, `2`=contact, `3`=task).
    pub default_item_type: Option<i32>,
    /// Underlying folder handle.
    pub handle: H,
}

/// Matching folder discovered by [`walk_outlook_folders_bfs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkedFolder<H> {
    /// Trimmed non-empty folder `EntryID`.
    pub entry_id: String,
    /// Folder display name.
    pub name: String,
    /// Hierarchical path (`Inbox`, `Archive/2026`, etc.).
    pub path: String,
    /// Owning store display name.
    pub store_name: Option<String>,
    /// Underlying folder handle.
    pub handle: H,
}

/// Performs a bounded breadth-first traversal across Outlook store roots, collecting folders
/// whose `DefaultItemType` equals `target_item_type`.
///
/// Guarantees bounded COM traversal via `limits.max_visited`, `EntryID` cycle/deduplication
/// tracking, `limits.max_depth`, `limits.max_subfolders_per_node`, and `limits.max_results`.
/// Breadth-first order ensures shallow top-level folders (such as `Calendar`, `Contacts`, and
/// `Tasks`) across all stores are discovered before deep mail subfolder trees consume the budget.
#[must_use]
pub fn walk_outlook_folders_bfs<H, F>(
    roots: Vec<FolderWalkRoot<H>>,
    target_item_type: i32,
    limits: FolderWalkLimits,
    mut for_each_child: F,
) -> Vec<WalkedFolder<H>>
where
    H: Clone,
    F: FnMut(&H, usize, &mut dyn FnMut(Option<FolderWalkChild<H>>) -> bool),
{
    let mut out = Vec::new();
    if limits.max_results == 0 || limits.max_visited == 0 || limits.max_depth == 0 {
        return out;
    }

    let mut seen_entry_ids: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(H, String, Option<String>, usize)> = VecDeque::new();
    for root in roots.into_iter().take(MAX_OUTLOOK_ROOT_STORES) {
        if let Some(id) = root
            .entry_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !seen_entry_ids.insert(id.to_string())
        {
            continue;
        }
        queue.push_back((root.handle, String::new(), root.store_name, 0));
    }

    let mut visited = 0usize;
    while let Some((parent, prefix, store_name, depth)) = queue.pop_front() {
        if out.len() >= limits.max_results || visited >= limits.max_visited {
            break;
        }
        if depth >= limits.max_depth {
            continue;
        }
        let cap = limits
            .max_subfolders_per_node
            .min(limits.max_visited.saturating_sub(visited));
        if cap == 0 {
            break;
        }

        for_each_child(&parent, cap, &mut |maybe_child| {
            if out.len() >= limits.max_results || visited >= limits.max_visited {
                return false;
            }
            visited += 1;
            let Some(child) = maybe_child else {
                return visited < limits.max_visited;
            };
            let trimmed_id = child.entry_id.trim();
            if !trimmed_id.is_empty() && !seen_entry_ids.insert(trimmed_id.to_string()) {
                return visited < limits.max_visited;
            }
            let path = if prefix.is_empty() {
                child.name.clone()
            } else {
                format!("{prefix}/{}", child.name)
            };
            if child.default_item_type == Some(target_item_type) && !trimmed_id.is_empty() {
                out.push(WalkedFolder {
                    entry_id: trimmed_id.to_string(),
                    name: child.name,
                    path: path.clone(),
                    store_name: store_name.clone(),
                    handle: child.handle.clone(),
                });
            }
            let keep_going = out.len() < limits.max_results && visited < limits.max_visited;
            if keep_going && depth + 1 < limits.max_depth {
                queue.push_back((child.handle, path, store_name.clone(), depth + 1));
            }
            keep_going
        });
    }

    out
}

/// Probes whether Classic Outlook (`Outlook.Application`) is registered on Windows without
/// launching the Outlook process.
#[cfg(target_os = "windows")]
#[must_use]
pub fn probe_outlook_status() -> WindowsOutlookStatus {
    outlook::probe_outlook_status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Timelike;

    #[test]
    fn olk_id_helpers_validate_prefix_and_reject_malformed_inputs() {
        assert_eq!(format_olk_id("00000000ABCD"), "olk:00000000ABCD");
        assert!(has_olk_id_prefix("olk:ABC"));
        assert!(has_olk_id_prefix("  OLK:ABC  "));
        assert!(!has_olk_id_prefix("ek:ABC"));

        assert_eq!(parse_olk_id("olk:ABC-123"), Some("ABC-123"));
        assert_eq!(parse_olk_id("OLK:ABC-123"), Some("ABC-123"));
        assert_eq!(parse_olk_id("olk:"), None);
        assert_eq!(parse_olk_id("olk: bad"), None);
        assert_eq!(parse_olk_id("olk:bad\nid"), None);
        assert_eq!(parse_olk_id(&format!("olk:{}", "a".repeat(300))), None);
    }

    #[test]
    fn entry_id_to_uid_is_deterministic_and_nonzero() {
        let a = entry_id_to_uid("000000001A447390AA6611CD9BC800AA002FC45A0900");
        let b = entry_id_to_uid("000000001A447390AA6611CD9BC800AA002FC45A0900");
        let c = entry_id_to_uid("000000001A447390AA6611CD9BC800AA002FC45A0901");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, 0);
        assert_ne!(entry_id_to_uid(""), 0);
    }

    #[test]
    fn ole_date_conversion_handles_normal_roundtrip_sentinel_and_bounds() {
        let dt = DateTime::parse_from_rfc3339("2026-12-08T15:30:00Z")
            .expect("rfc3339")
            .to_utc();
        let ole = utc_to_ole_date(dt);
        let roundtrip = ole_date_to_utc(ole).expect("valid roundtrip");
        assert_eq!(roundtrip, dt);

        // Negative OLE date (-1.25 = 1899-12-29 06:00:00).
        let neg = ole_date_to_naive(-1.25).expect("negative ole date");
        assert_eq!(neg.date(), NaiveDate::from_ymd_opt(1899, 12, 29).unwrap());
        assert_eq!(neg.hour(), 6);

        // Outlook 4501-01-01 sentinel and invalid floats return None.
        assert!(ole_date_to_utc(949_998.0).is_none());
        assert!(ole_date_to_utc(f64::NAN).is_none());
        assert!(ole_date_to_utc(f64::INFINITY).is_none());
        assert!(ole_date_to_utc(-200_000.0).is_none());
    }

    #[test]
    fn outlook_restrict_window_pads_boundaries() {
        let start = DateTime::parse_from_rfc3339("2026-12-08T00:00:00Z")
            .unwrap()
            .to_utc();
        let end = DateTime::parse_from_rfc3339("2026-12-10T00:00:00Z")
            .unwrap()
            .to_utc();
        let filter = format_outlook_restrict_window(start, end);
        assert_eq!(
            filter,
            "[Start] <= '12/11/2026 12:00 AM' AND [End] >= '12/07/2026 12:00 AM'"
        );
    }

    #[test]
    fn bounded_outlook_scan_cap_clamps_i32_max_negative_and_exhausted_budgets() {
        assert_eq!(bounded_outlook_scan_cap(-5, 100, 0), 0);
        assert_eq!(bounded_outlook_scan_cap(i32::MAX, 4_000, 0), 4_000);
        assert_eq!(bounded_outlook_scan_cap(i32::MAX, 4_000, 3_950), 50);
        assert_eq!(bounded_outlook_scan_cap(500, 4_000, 4_000), 0);
        assert_eq!(bounded_outlook_scan_cap(500, 4_000, 5_000), 0);
        assert_eq!(bounded_outlook_scan_cap(42, 4_000, 10), 42);
    }
}
