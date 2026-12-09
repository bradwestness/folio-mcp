//! Pure-Rust Apple Mail `.emlx` parser, `V<N>` directory discovery, mailbox URL decoder,
//! and bounded, symlink-safe `.emlx` file reader.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::error::{FolioError, Result};
use crate::mail::mime::MAX_MIME_INPUT_BYTES;
use crate::sanitize::sanitize_single_line;

/// Maximum `.emlx` file bytes read from disk (MIME payload + trailing XML plist).
pub const MAX_EMLX_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum byte-count header line length in an `.emlx` file.
const MAX_EMLX_HEADER_LINE_BYTES: usize = 64;
/// Maximum directory depth when locating `<rowid>.emlx` under `~/Library/Mail/V<N>`.
const MAX_MAIL_WALK_DEPTH: usize = 12;
/// Maximum directory entries inspected when locating `.emlx` files.
const MAX_MAIL_WALK_ENTRIES: usize = 200_000;
/// Check walk deadline every N visited entries to avoid per-entry clock overhead.
const DEADLINE_CHECK_STRIDE: usize = 1024;

/// Discovers the newest numeric `V<N>` directory under `mail_base` (e.g. `~/Library/Mail`)
/// that contains a regular file `MailData/Envelope Index`.
#[must_use]
pub fn find_latest_mail_version_dir(mail_base: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(mail_base).ok()?;
    let mut best: Option<(u32, PathBuf)> = None;

    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(num_str) = name_str.strip_prefix('V') else {
            continue;
        };
        if num_str.is_empty() || num_str.len() > 4 || !num_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(ver) = num_str.parse::<u32>() else {
            continue;
        };
        let candidate = entry.path();
        let index = candidate.join("MailData").join("Envelope Index");
        if std::fs::symlink_metadata(&index).is_ok_and(|m| m.is_file())
            && best.as_ref().is_none_or(|(best_v, _)| ver > *best_v)
        {
            best = Some((ver, candidate));
        }
    }

    best.map(|(_, path)| path)
}

/// Parses an Apple Mail `.emlx` byte buffer and returns the raw RFC 5322 / MIME slice,
/// stripping the leading byte-count header line and trailing XML plist.
pub fn parse_emlx_bytes(raw: &[u8]) -> Result<&[u8]> {
    let header_scan_len = raw.len().min(MAX_EMLX_HEADER_LINE_BYTES);
    let Some(newline_pos) = raw[..header_scan_len].iter().position(|&b| b == b'\n') else {
        return Err(FolioError::Parse(
            "invalid .emlx file: missing byte-count header newline".into(),
        ));
    };

    let header_bytes = &raw[..newline_pos];
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| FolioError::Parse("invalid .emlx file: non-UTF-8 byte-count header".into()))?;
    let trimmed = header_str.trim_matches(|c| matches!(c, ' ' | '\t' | '\r'));
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FolioError::Parse(
            "invalid .emlx file: malformed byte-count header".into(),
        ));
    }

    let declared_len: usize = trimmed
        .parse()
        .map_err(|_| FolioError::Parse("invalid .emlx file: byte count overflow".into()))?;
    let body_start = newline_pos + 1;
    let available = raw.len().saturating_sub(body_start);
    if declared_len > available {
        return Err(FolioError::Parse(
            "invalid .emlx file: declared MIME length exceeds file size".into(),
        ));
    }

    let capped_len = declared_len.min(MAX_MIME_INPUT_BYTES);
    Ok(&raw[body_start..body_start + capped_len])
}

/// Reads and parses an `.emlx` file strictly contained within `mail_root`, refusing symlinks,
/// non-regular files, path-traversal escapes, and files larger than [`MAX_EMLX_FILE_BYTES`].
pub fn read_emlx_mime(path: &Path, mail_root: &Path) -> Result<Vec<u8>> {
    let sym_meta = std::fs::symlink_metadata(path)
        .map_err(|err| FolioError::Backend(format!("failed to inspect .emlx file: {err}")))?;
    if !sym_meta.is_file() {
        return Err(FolioError::Backend(
            "refusing to read non-regular or symlinked .emlx entry".into(),
        ));
    }

    let canon_root = std::fs::canonicalize(mail_root)
        .map_err(|err| FolioError::Backend(format!("failed to resolve Mail.app root: {err}")))?;
    let canon_path = std::fs::canonicalize(path)
        .map_err(|err| FolioError::Backend(format!("failed to resolve .emlx path: {err}")))?;
    if !canon_path.starts_with(&canon_root) {
        return Err(FolioError::Backend(
            "refusing to read .emlx file outside Mail.app root directory".into(),
        ));
    }

    let file = File::open(&canon_path)
        .map_err(|err| FolioError::Backend(format!("failed to open .emlx file: {err}")))?;
    let meta = file
        .metadata()
        .map_err(|err| FolioError::Backend(format!("failed to inspect open .emlx file: {err}")))?;
    if !meta.is_file() {
        return Err(FolioError::Backend(
            "refusing to read non-regular .emlx descriptor".into(),
        ));
    }
    if meta.len() > MAX_EMLX_FILE_BYTES as u64 {
        return Err(FolioError::Backend(format!(
            ".emlx file exceeds maximum allowed size of {MAX_EMLX_FILE_BYTES} bytes"
        )));
    }

    let mut raw = Vec::new();
    file.take((MAX_EMLX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|err| FolioError::Backend(format!("failed to read .emlx file: {err}")))?;
    if raw.len() > MAX_EMLX_FILE_BYTES {
        return Err(FolioError::Backend(format!(
            ".emlx file exceeds maximum allowed size of {MAX_EMLX_FILE_BYTES} bytes"
        )));
    }

    let mime = parse_emlx_bytes(&raw)?;
    Ok(mime.to_vec())
}

/// Locates `<rowid>.emlx` (or fallback `<rowid>.partial.emlx`) under `mail_root` using an
/// iterative, symlink-skipping, depth- and entry-bounded traversal.
#[must_use]
pub fn locate_emlx_file(mail_root: &Path, rowid: u64) -> Option<PathBuf> {
    locate_emlx_files(mail_root, &[rowid], None).remove(&rowid)
}

/// Locates `<rowid>.emlx` (preferring full over `<rowid>.partial.emlx`) for a batch of message
/// ROWIDs in a single bounded, symlink-skipping traversal under `mail_root`.
///
/// Stops early once every requested ROWID has a full `.emlx` match, when `MAX_MAIL_WALK_ENTRIES`
/// entries have been inspected, or when `deadline` is reached.
#[must_use]
pub fn locate_emlx_files(
    mail_root: &Path,
    rowids: &[u64],
    deadline: Option<Instant>,
) -> BTreeMap<u64, PathBuf> {
    let mut remaining_full: HashSet<u64> = rowids.iter().copied().collect();
    if remaining_full.is_empty() {
        return BTreeMap::new();
    }

    let mut stack: Vec<(PathBuf, usize)> = vec![(mail_root.to_path_buf(), 0)];
    let mut visited = 0usize;
    let mut full_matches: BTreeMap<u64, PathBuf> = BTreeMap::new();
    let mut partial_matches: BTreeMap<u64, PathBuf> = BTreeMap::new();

    'walk: while let Some((dir, depth)) = stack.pop() {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        if depth > MAX_MAIL_WALK_DEPTH {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_MAIL_WALK_ENTRIES {
                break 'walk;
            }
            if visited.is_multiple_of(DEADLINE_CHECK_STRIDE)
                && deadline.is_some_and(|d| Instant::now() >= d)
            {
                break 'walk;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            if ft.is_file() {
                if let Some((rowid, is_full)) = parse_emlx_filename(&name)
                    && remaining_full.contains(&rowid)
                {
                    if is_full {
                        full_matches.insert(rowid, entry.path());
                        remaining_full.remove(&rowid);
                        if remaining_full.is_empty() {
                            break 'walk;
                        }
                    } else {
                        partial_matches.entry(rowid).or_insert_with(|| entry.path());
                    }
                }
            } else if ft.is_dir() && depth < MAX_MAIL_WALK_DEPTH {
                // Skip `MailData` (SQLite indexes/plists, never contains .emlx messages).
                if depth == 0 && name == "MailData" {
                    continue;
                }
                stack.push((entry.path(), depth + 1));
            }
        }
    }

    for (rowid, path) in partial_matches {
        full_matches.entry(rowid).or_insert(path);
    }
    full_matches
}

fn parse_emlx_filename(name: &OsStr) -> Option<(u64, bool)> {
    let s = name.to_str()?;
    if let Some(stem) = s.strip_suffix(".partial.emlx") {
        return Some((stem.parse::<u64>().ok()?, false));
    }
    if let Some(stem) = s.strip_suffix(".emlx") {
        return Some((stem.parse::<u64>().ok()?, true));
    }
    None
}

/// Converts a Mail.app `mailboxes.url` value (e.g. `imap://<uuid>/%5BGmail%5D/Sent%20Mail`)
/// into a clean, percent-decoded, single-line mailbox name.
#[must_use]
pub fn decode_mailbox_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let path_part = if let Some((_, rest)) = trimmed.split_once("://") {
        rest.split_once('/').map_or(rest, |(_, p)| p)
    } else {
        trimmed
    };
    let decoded = percent_decode_utf8(path_part);
    let cleaned = decoded.trim_matches('/');
    let safe = sanitize_single_line(cleaned, 256);
    if safe.is_empty() {
        sanitize_single_line(trimmed, 256)
    } else {
        safe
    }
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_emlx_byte_count_and_strips_plist_trailer() {
        let mime = b"From: alice@example.com\r\nSubject: Hi\r\n\r\nHello world!\r\n";
        let plist = b"<?xml version=\"1.0\"?><plist><dict/></plist>";
        let mut raw = format!("  {}  \n", mime.len()).into_bytes();
        raw.extend_from_slice(mime);
        raw.extend_from_slice(plist);

        let extracted = parse_emlx_bytes(&raw).expect("valid emlx");
        assert_eq!(extracted, mime);

        assert!(parse_emlx_bytes(b"notanumber\nbody").is_err());
        assert!(parse_emlx_bytes(b"9999\nshort").is_err());
        assert!(parse_emlx_bytes(b"no-newline").is_err());
    }

    #[test]
    fn decodes_apple_mail_mailbox_urls() {
        assert_eq!(decode_mailbox_url("imap://1234-ABCD/INBOX"), "INBOX");
        assert_eq!(
            decode_mailbox_url("imap://1234-ABCD/%5BGmail%5D/Sent%20Mail"),
            "[Gmail]/Sent Mail"
        );
        assert_eq!(
            decode_mailbox_url("local://UUID/Work/2026%20Archive/"),
            "Work/2026 Archive"
        );
    }

    #[test]
    fn finds_highest_numeric_v_directory_with_envelope_index() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("V9/MailData")).unwrap();
        std::fs::write(dir.path().join("V9/MailData/Envelope Index"), b"").unwrap();
        std::fs::create_dir_all(dir.path().join("V10/MailData")).unwrap();
        std::fs::write(dir.path().join("V10/MailData/Envelope Index"), b"").unwrap();
        std::fs::create_dir_all(dir.path().join("V11/MailData")).unwrap();
        // V11 has no Envelope Index file, so V10 must win.

        let picked = find_latest_mail_version_dir(dir.path()).expect("v10");
        assert_eq!(picked, dir.path().join("V10"));
    }

    #[test]
    fn locate_emlx_files_batches_prefers_full_and_respects_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let msgs = dir.path().join("Acc/INBOX.mbox/Messages");
        std::fs::create_dir_all(&msgs).unwrap();
        let full_1 = msgs.join("1.emlx");
        let partial_1 = msgs.join("1.partial.emlx");
        let partial_2 = msgs.join("2.partial.emlx");
        std::fs::write(&full_1, b"0\n").unwrap();
        std::fs::write(&partial_1, b"0\n").unwrap();
        std::fs::write(&partial_2, b"0\n").unwrap();

        let found = locate_emlx_files(dir.path(), &[1, 2, 3], None);
        assert_eq!(found.get(&1), Some(&full_1));
        assert_eq!(found.get(&2), Some(&partial_2));
        assert!(!found.contains_key(&3));

        // An already-expired deadline terminates immediately without scanning.
        let expired = Instant::now();
        let none_found = locate_emlx_files(dir.path(), &[1, 2], Some(expired));
        assert!(none_found.is_empty());
    }
}
