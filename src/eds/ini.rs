//! Pure-Rust `GLib` `GKeyFile` (INI) parser for Evolution Data Server `Source.Data` payloads.

use crate::eds::sexp::MAX_EDS_UID_BYTES;
use crate::sanitize::sanitize_single_line;

/// Maximum byte length inspected from a single EDS `Source.Data` INI document.
const MAX_SOURCE_DATA_BYTES: usize = 256 * 1024;

/// Parsed raw sections from a single EDS `Source.Data` keyfile.
#[derive(Debug, Default)]
pub(crate) struct ParsedSource {
    pub uid: String,
    pub display_name: Option<String>,
    pub webdav_display_name: Option<String>,
    pub enabled: bool,
    pub fail_closed: bool,
    pub has_goa_section: bool,
    pub parent: Option<String>,
    pub goa_account_id: Option<String>,
    pub collection_calendar_enabled: Option<bool>,
    pub collection_contacts_enabled: Option<bool>,
    pub calendar: Option<CalendarSection>,
    pub addressbook: Option<AddressBookSection>,
}

/// Parsed `[Calendar]` keyfile section.
#[derive(Debug)]
pub(crate) struct CalendarSection {
    pub backend_name: Option<String>,
    pub enabled: bool,
    pub selected: bool,
    pub order: u32,
}

/// Parsed `[Address Book]` keyfile section.
#[derive(Debug)]
pub(crate) struct AddressBookSection {
    pub backend_name: Option<String>,
    pub enabled: bool,
    pub order: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    DataSource,
    Goa,
    Collection,
    Calendar,
    AddressBook,
    WebDav,
}

/// Parses a single EDS `Source.Data` `GLib` keyfile string into a [`ParsedSource`].
///
/// Fails closed (marks `enabled = false`) if `raw` exceeds [`MAX_SOURCE_DATA_BYTES`] so
/// truncated `Enabled=false` or `[GNOME Online Accounts]` sections can never fail open.
#[must_use]
pub(crate) fn parse_source_ini(uid: &str, raw: &str) -> ParsedSource {
    if raw.len() > MAX_SOURCE_DATA_BYTES {
        return ParsedSource {
            uid: uid.to_string(),
            enabled: false,
            ..ParsedSource::default()
        };
    }

    let mut parsed = ParsedSource {
        uid: uid.to_string(),
        enabled: true,
        ..ParsedSource::default()
    };

    let mut section = Section::None;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(sec_name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = match sec_name.trim() {
                "Data Source" => Section::DataSource,
                "GNOME Online Accounts" => {
                    parsed.has_goa_section = true;
                    Section::Goa
                }
                "Collection" => Section::Collection,
                "Calendar" => {
                    parsed.calendar.get_or_insert(CalendarSection {
                        backend_name: None,
                        enabled: true,
                        selected: true,
                        order: u32::MAX,
                    });
                    Section::Calendar
                }
                "Address Book" => {
                    parsed.addressbook.get_or_insert(AddressBookSection {
                        backend_name: None,
                        enabled: true,
                        order: u32::MAX,
                    });
                    Section::AddressBook
                }
                "WebDAV Backend" => Section::WebDav,
                _ => Section::None,
            };
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        // Skip localized keys like `DisplayName[fr]`.
        if key.contains('[') {
            continue;
        }
        let val = unescape_keyfile_value(raw_val.trim());
        apply_key_value(&mut parsed, section, key, &val);
    }

    if parsed.fail_closed || (parsed.has_goa_section && parsed.goa_account_id.is_none()) {
        parsed.enabled = false;
    }

    parsed
}

fn apply_key_value(parsed: &mut ParsedSource, section: Section, key: &str, val: &str) {
    match section {
        Section::DataSource => apply_data_source_key(parsed, key, val),
        Section::Goa => apply_goa_key(parsed, key, val),
        Section::Collection => apply_collection_key(parsed, key, val),
        Section::Calendar => apply_calendar_key(parsed, key, val),
        Section::AddressBook => apply_addressbook_key(parsed, key, val),
        Section::WebDav => {
            if key == "DisplayName" && !val.is_empty() {
                parsed.webdav_display_name = Some(val.to_string());
            }
        }
        Section::None => {}
    }
}

fn apply_data_source_key(parsed: &mut ParsedSource, key: &str, val: &str) {
    match key {
        "DisplayName" if !val.is_empty() => parsed.display_name = Some(val.to_string()),
        "Enabled" => {
            if let Some(b) = parse_keyfile_bool(val) {
                parsed.enabled = b;
            } else {
                parsed.fail_closed = true;
            }
        }
        "Parent" => {
            let p = val.trim();
            if p.len() > MAX_EDS_UID_BYTES || p.chars().any(char::is_control) {
                // Oversized or malformed Parent UID cannot be resolved reliably; fail closed.
                parsed.parent = None;
                parsed.fail_closed = true;
            } else if !p.is_empty() {
                parsed.parent = Some(p.to_string());
            } else {
                parsed.parent = None;
            }
        }
        _ => {}
    }
}

fn apply_goa_key(parsed: &mut ParsedSource, key: &str, val: &str) {
    if key == "AccountId" {
        let trimmed = val.trim();
        let sanitized = sanitize_single_line(trimmed, MAX_EDS_UID_BYTES);
        if trimmed.is_empty()
            || trimmed.len() > MAX_EDS_UID_BYTES
            || sanitized.is_empty()
            || sanitized != trimmed
        {
            parsed.goa_account_id = None;
            parsed.fail_closed = true;
        } else {
            parsed.goa_account_id = Some(sanitized);
        }
    }
}

fn apply_collection_key(parsed: &mut ParsedSource, key: &str, val: &str) {
    match key {
        "CalendarEnabled" => {
            if let Some(b) = parse_keyfile_bool(val) {
                parsed.collection_calendar_enabled = Some(b);
            } else {
                parsed.collection_calendar_enabled = Some(false);
                parsed.fail_closed = true;
            }
        }
        "ContactsEnabled" => {
            if let Some(b) = parse_keyfile_bool(val) {
                parsed.collection_contacts_enabled = Some(b);
            } else {
                parsed.collection_contacts_enabled = Some(false);
                parsed.fail_closed = true;
            }
        }
        _ => {}
    }
}

fn apply_calendar_key(parsed: &mut ParsedSource, key: &str, val: &str) {
    let Some(cal) = &mut parsed.calendar else {
        return;
    };
    match key {
        "BackendName" => {
            let b = sanitize_single_line(val, 64);
            if !b.is_empty() {
                cal.backend_name = Some(b);
            }
        }
        "Enabled" => {
            if let Some(b) = parse_keyfile_bool(val) {
                cal.enabled = b;
            } else {
                cal.enabled = false;
                parsed.fail_closed = true;
            }
        }
        "Selected" => {
            if let Some(b) = parse_keyfile_bool(val) {
                cal.selected = b;
            }
        }
        "Order" => {
            if let Ok(ord) = val.trim().parse::<u32>() {
                cal.order = ord;
            }
        }
        _ => {}
    }
}

fn apply_addressbook_key(parsed: &mut ParsedSource, key: &str, val: &str) {
    let Some(ab) = &mut parsed.addressbook else {
        return;
    };
    match key {
        "BackendName" => {
            let b = sanitize_single_line(val, 64);
            if !b.is_empty() {
                ab.backend_name = Some(b);
            }
        }
        "Enabled" => {
            if let Some(b) = parse_keyfile_bool(val) {
                ab.enabled = b;
            } else {
                ab.enabled = false;
                parsed.fail_closed = true;
            }
        }
        "Order" => {
            if let Ok(ord) = val.trim().parse::<u32>() {
                ab.order = ord;
            }
        }
        _ => {}
    }
}

fn parse_keyfile_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn unescape_keyfile_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('s') => out.push(' '),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') | None => out.push('\\'),
                Some(other) => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    out
}
