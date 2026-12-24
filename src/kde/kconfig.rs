//! Bounded pure-Rust parser for KDE `KConfig` INI files (`akonadi_*rc`, `mailtransports`).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use crate::error::{FolioError, Result};

/// Maximum `KConfig` file size accepted (256 KiB) to prevent unbounded memory growth.
pub const MAX_KCONFIG_BYTES: usize = 256 * 1024;

/// Maximum number of sections retained from a single `KConfig` file.
const MAX_KCONFIG_SECTIONS: usize = 256;

/// Maximum number of key-value entries retained per section.
const MAX_KCONFIG_KEYS_PER_SECTION: usize = 256;

/// Parsed KDE `KConfig` document mapping section name -> (`key` -> unescaped value).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KConfigFile {
    sections: BTreeMap<String, BTreeMap<String, String>>,
}

impl KConfigFile {
    /// Parses a `KConfig` string, failing closed if `raw` exceeds [`MAX_KCONFIG_BYTES`].
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.len() > MAX_KCONFIG_BYTES {
            return Err(FolioError::Parse(format!(
                "KConfig file exceeds maximum size of {MAX_KCONFIG_BYTES} bytes"
            )));
        }
        let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut current_section = String::new();

        for raw_line in raw.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(group) = parse_section_header(line) {
                current_section = group;
                if sections.len() < MAX_KCONFIG_SECTIONS {
                    sections.entry(current_section.clone()).or_default();
                }
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            // Skip localized keys like `Name[de]` and immutable markers like `[$i]`.
            if key.is_empty() || key.contains('[') {
                continue;
            }
            if !sections.contains_key(&current_section) && sections.len() >= MAX_KCONFIG_SECTIONS {
                continue;
            }
            let group_map = sections.entry(current_section.clone()).or_default();
            if group_map.len() >= MAX_KCONFIG_KEYS_PER_SECTION && !group_map.contains_key(key) {
                continue;
            }
            group_map.insert(key.to_string(), unescape_kconfig_value(raw_val.trim()));
        }

        Ok(Self { sections })
    }

    /// Reads and parses a `KConfig` file on disk after verifying it is a regular file inside
    /// `allowed_root` (blocking symlink escapes and oversized files).
    pub fn load_bounded(path: &Path, allowed_root: &Path) -> Result<Self> {
        let canonical_root = std::fs::canonicalize(allowed_root).map_err(|err| {
            FolioError::Config(format!(
                "failed to resolve KDE config root {}: {err}",
                allowed_root.display()
            ))
        })?;
        let canonical_file = std::fs::canonicalize(path).map_err(|err| {
            FolioError::Config(format!(
                "failed to resolve KDE config file {}: {err}",
                path.display()
            ))
        })?;
        if !canonical_file.starts_with(&canonical_root) {
            return Err(FolioError::Config(format!(
                "refusing KDE config symlink outside {}: {}",
                allowed_root.display(),
                path.display()
            )));
        }

        let file = std::fs::File::open(&canonical_file).map_err(|err| {
            FolioError::Config(format!(
                "failed to open KDE config file {}: {err}",
                path.display()
            ))
        })?;
        let meta = file.metadata().map_err(|err| {
            FolioError::Config(format!(
                "failed to inspect KDE config file {}: {err}",
                path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(FolioError::Config(format!(
                "KDE config path is not a regular file: {}",
                path.display()
            )));
        }
        if meta.len() > MAX_KCONFIG_BYTES as u64 {
            return Err(FolioError::Config(format!(
                "KDE config file {} exceeds maximum size of {MAX_KCONFIG_BYTES} bytes",
                path.display()
            )));
        }

        let mut buf = Vec::new();
        file.take((MAX_KCONFIG_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|err| {
                FolioError::Config(format!(
                    "failed to read KDE config file {}: {err}",
                    path.display()
                ))
            })?;
        if buf.len() > MAX_KCONFIG_BYTES {
            return Err(FolioError::Config(format!(
                "KDE config file {} exceeds maximum size of {MAX_KCONFIG_BYTES} bytes",
                path.display()
            )));
        }
        let raw = String::from_utf8(buf).map_err(|_| {
            FolioError::Parse(format!(
                "KDE config file {} is not valid UTF-8",
                path.display()
            ))
        })?;
        Self::parse(&raw)
    }

    /// Returns a value by section and key (case-sensitive key, exact section).
    #[must_use]
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.sections
            .get(section)
            .and_then(|sec| sec.get(key))
            .map(String::as_str)
    }

    /// Returns a boolean value (`true`/`1` vs `false`/`0`) if present and valid.
    #[must_use]
    pub fn get_bool(&self, section: &str, key: &str) -> Option<bool> {
        match self.get(section, key)?.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        }
    }

    /// Returns an iterator over all `(section_name, entries)` pairs in deterministic order.
    pub fn sections(&self) -> impl Iterator<Item = (&str, &BTreeMap<String, String>)> {
        self.sections.iter().map(|(k, v)| (k.as_str(), v))
    }
}

/// Splits a `KConfig` comma-separated string list while respecting `\,` escapes.
#[must_use]
pub fn split_kconfig_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                current.push(next);
            } else {
                current.push('\\');
            }
        } else if ch == ',' {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    out
}

fn parse_section_header(line: &str) -> Option<String> {
    let inner = line.strip_prefix('[')?.strip_suffix(']')?;
    // Ignore trailing `[$i]` immutability markers on section headers.
    let cleaned = inner.strip_suffix("][$i").unwrap_or(inner).trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

fn unescape_kconfig_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('s') => out.push(' '),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') | None => out.push('\\'),
                // Keep `\,` escaped so `split_kconfig_list` can distinguish literal commas.
                Some(',') => {
                    out.push('\\');
                    out.push(',');
                }
                Some(other) => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kconfig_sections_escapes_and_lists() {
        let raw = r"
# Akonadi resource config
[General][$i]
displayName=Work\sNextcloud
displayName[fr]=Travail
remoteUrls=CalDav|https://cloud.example.com/dav/cal/,CardDav|https://cloud.example.com/dav/addr/
enabled=true
";
        let cfg = KConfigFile::parse(raw).expect("valid kconfig");
        assert_eq!(cfg.get("General", "displayName"), Some("Work Nextcloud"));
        assert_eq!(cfg.get_bool("General", "enabled"), Some(true));
        let urls = split_kconfig_list(cfg.get("General", "remoteUrls").unwrap());
        assert_eq!(
            urls,
            vec![
                "CalDav|https://cloud.example.com/dav/cal/",
                "CardDav|https://cloud.example.com/dav/addr/",
            ]
        );
    }

    #[test]
    fn rejects_oversized_kconfig() {
        let huge = "a".repeat(MAX_KCONFIG_BYTES + 1);
        assert!(KConfigFile::parse(&huge).is_err());
    }
}
