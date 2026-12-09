//! Pure-Rust Evolution Data Server (EDS) S-expression builders, calendar ID helpers,
//! and D-Bus endpoint target validators.

use std::collections::HashSet;

use chrono::{DateTime, Datelike, Duration, TimeZone, Utc};

use crate::error::{FolioError, Result};

/// Prefix used on `CalendarSummary.id` values served by the EDS local cache adapter.
pub const EDS_CALENDAR_ID_PREFIX: &str = "eds:";

/// Maximum length in bytes of a sanitized EDS source UID.
pub const MAX_EDS_UID_BYTES: usize = 256;

/// Maximum length in bytes for a single escaped S-expression string literal.
const MAX_SEXP_LITERAL_BYTES: usize = 1_024;

/// Maximum number of recurring master UIDs hydrated in a single batched `uid?` query.
pub const MAX_RECURRING_UID_HYDRATION: usize = 64;

const MAX_DBUS_TARGET_BYTES: usize = 512;
const EDS_OBJECT_PATH_PREFIX: &str = "/org/gnome/evolution/dataserver/";
const EDS_BUS_PREFIX: &str = "org.gnome.evolution.dataserver.";

/// Formats an EDS calendar source UID as an explicit `eds:<uid>` calendar ID.
#[must_use]
pub fn format_eds_calendar_id(uid: &str) -> String {
    format!("{EDS_CALENDAR_ID_PREFIX}{uid}")
}

/// Returns `true` if `raw` begins with the `eds:` calendar ID prefix (case-insensitive).
#[must_use]
pub fn has_eds_calendar_id_prefix(raw: &str) -> bool {
    raw.trim()
        .get(..EDS_CALENDAR_ID_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(EDS_CALENDAR_ID_PREFIX))
}

/// Parses an explicit `eds:<uid>` calendar ID, returning the validated raw EDS UID.
///
/// Returns `None` if `raw` does not start with `eds:` or if the UID is empty, oversized,
/// or contains control characters / surrounding whitespace.
#[must_use]
pub fn parse_eds_calendar_id(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let uid = trimmed.strip_prefix(EDS_CALENDAR_ID_PREFIX)?;
    if uid.is_empty()
        || uid.len() > MAX_EDS_UID_BYTES
        || uid != uid.trim()
        || uid.chars().any(char::is_control)
    {
        return None;
    }
    Some(uid)
}

/// Returns `true` if `raw` looks like an `http://` or `https://` CalDAV calendar URL.
#[must_use]
pub fn is_http_calendar_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

/// Escapes an untrusted string for safe embedding inside an EDS S-expression double-quoted
/// string literal (`"..."`).
///
/// Replaces `\r`, `\n`, and `\t` with spaces, strips all other control characters (including
/// NUL), escapes `\` and `"`, and caps the emitted byte length.
#[must_use]
pub fn escape_sexp_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SEXP_LITERAL_BYTES));
    for ch in raw.chars() {
        let mapped = match ch {
            '\r' | '\n' | '\t' => Some(" "),
            '\\' => Some(r"\\"),
            '"' => Some(r#"\""#),
            c if c.is_control() => None,
            _ => None,
        };
        if let Some(piece) = mapped {
            if out.len() + piece.len() > MAX_SEXP_LITERAL_BYTES {
                break;
            }
            out.push_str(piece);
        } else if !ch.is_control() {
            let len = ch.len_utf8();
            if out.len() + len > MAX_SEXP_LITERAL_BYTES {
                break;
            }
            out.push(ch);
        }
    }
    out
}

/// Builds an EDS Calendar `occur-in-time-range?` S-expression with ±24h boundary padding.
///
/// The ±24h padding prevents EDS's default-timezone handling of floating or `VALUE=DATE`
/// all-day events from dropping events near window edges; the Rust RFC 5545 expander then
/// applies the exact `[start, end)` filter.
#[must_use]
pub fn build_time_range_sexp(start: DateTime<Utc>, end: DateTime<Utc>) -> String {
    let min_dt = Utc
        .with_ymd_and_hms(1, 1, 1, 0, 0, 0)
        .single()
        .unwrap_or(start);
    let max_dt = Utc
        .with_ymd_and_hms(9999, 12, 31, 23, 59, 59)
        .single()
        .unwrap_or(end);

    let padded_start = start
        .checked_sub_signed(Duration::hours(24))
        .filter(|dt| dt.year() >= 1)
        .map_or(min_dt, |dt| dt.max(min_dt));
    let padded_end = end
        .checked_add_signed(Duration::hours(24))
        .filter(|dt| dt.year() <= 9999)
        .map_or(max_dt, |dt| dt.min(max_dt));

    format!(
        "(occur-in-time-range? (make-time \"{}\") (make-time \"{}\"))",
        padded_start.format("%Y%m%dT%H%M%SZ"),
        padded_end.format("%Y%m%dT%H%M%SZ"),
    )
}

/// Builds a batched `(or (uid? "...") ...)` S-expression to hydrate all detached
/// `RECURRENCE-ID` overrides for up to [`MAX_RECURRING_UID_HYDRATION`] unique master UIDs.
#[must_use]
pub fn build_uid_batch_sexp(uids: &[String]) -> Option<String> {
    let mut seen = HashSet::new();
    let mut terms = Vec::new();
    for raw in uids {
        if terms.len() >= MAX_RECURRING_UID_HYDRATION {
            break;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || !seen.insert(trimmed) {
            continue;
        }
        let escaped = escape_sexp_string(trimmed);
        if !escaped.is_empty() {
            terms.push(format!("(uid? \"{escaped}\")"));
        }
    }
    match terms.len() {
        0 => None,
        1 => terms.into_iter().next(),
        _ => Some(format!("(or {})", terms.join(" "))),
    }
}

/// Builds an EDS `AddressBook` S-expression for `search_contacts`.
#[must_use]
pub fn build_contact_search_sexp(query: Option<&str>) -> String {
    let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) else {
        return "#t".to_string();
    };
    let escaped = escape_sexp_string(q);
    if escaped.is_empty() {
        "#t".to_string()
    } else {
        format!("(contains \"x-evolution-any-field\" \"{escaped}\")")
    }
}

/// Builds an EDS `AddressBook` S-expression matching an exact email address.
#[must_use]
pub fn build_contact_email_sexp(email: &str) -> String {
    let escaped = escape_sexp_string(email.trim());
    format!("(is \"email\" \"{escaped}\")")
}

/// Validates a `(object_path, bus_name)` pair returned by `OpenCalendar` or `OpenAddressBook`
/// before dispatching subsequent D-Bus calls to it.
pub fn validate_eds_backend_target(object_path: &str, bus_name: &str) -> Result<()> {
    if object_path.is_empty()
        || object_path.len() > MAX_DBUS_TARGET_BYTES
        || !object_path.starts_with(EDS_OBJECT_PATH_PREFIX)
        || object_path.ends_with('/')
        || object_path.contains("//")
        || !object_path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'/' || b == b'_')
    {
        return Err(FolioError::Backend(
            "EDS factory returned an unexpected D-Bus object path".into(),
        ));
    }

    let valid_bus = !bus_name.is_empty()
        && bus_name.len() <= MAX_DBUS_TARGET_BYTES
        && (is_valid_eds_well_known_bus(bus_name) || is_valid_dbus_unique_name(bus_name));
    if !valid_bus {
        return Err(FolioError::Backend(
            "EDS factory returned an unexpected D-Bus bus name".into(),
        ));
    }

    Ok(())
}

fn is_valid_eds_well_known_bus(bus_name: &str) -> bool {
    let Some(suffix) = bus_name.strip_prefix(EDS_BUS_PREFIX) else {
        return false;
    };
    !suffix.is_empty()
        && !suffix.starts_with('.')
        && !suffix.ends_with('.')
        && !suffix.contains("..")
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_dbus_unique_name(bus_name: &str) -> bool {
    let Some(rest) = bus_name.strip_prefix(':') else {
        return false;
    };
    let mut parts = rest.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    valid_part(first) && valid_part(second) && parts.all(valid_part)
}

/// Selects the highest-versioned EDS bus name matching `<prefix><digits>` from `names`,
/// falling back to `default_name` if none match.
#[must_use]
pub fn pick_eds_bus_name(names: &[String], prefix: &str, default_name: &str) -> String {
    names
        .iter()
        .filter_map(|name| {
            let suffix = name.strip_prefix(prefix)?;
            if suffix.is_empty() || suffix.len() > 4 || !suffix.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let ver = suffix.parse::<u32>().ok()?;
            Some((ver, name.as_str()))
        })
        .max_by_key(|(ver, _)| *ver)
        .map_or_else(|| default_name.to_string(), |(_, name)| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_sexp_quotes_backslashes_and_control_chars() {
        let injected = "alice\" ) (or #t \"x\\y\n\r\t\0\x07";
        let escaped = escape_sexp_string(injected);
        assert_eq!(escaped, r#"alice\" ) (or #t \"x\\y   "#);
        assert!(!escaped.contains('\0'));
        assert!(!escaped.contains('\n'));
        assert!(!escaped.contains('\x07'));

        let long = "a".repeat(2_000);
        assert!(escape_sexp_string(&long).len() <= MAX_SEXP_LITERAL_BYTES);
    }

    #[test]
    fn builds_time_range_sexp_with_safe_padding_and_clamping() {
        let start = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
        let end = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
        let sexp = build_time_range_sexp(start, end);
        assert_eq!(
            sexp,
            r#"(occur-in-time-range? (make-time "20261207T120000Z") (make-time "20261216T120000Z"))"#
        );

        // Year boundary clamping must not overflow into year 0 or 10000.
        let min_s = Utc.with_ymd_and_hms(1, 1, 1, 0, 0, 0).unwrap();
        let max_e = Utc.with_ymd_and_hms(9999, 12, 31, 23, 0, 0).unwrap();
        let clamped = build_time_range_sexp(min_s, max_e);
        assert!(clamped.contains("00010101T000000Z"));
        assert!(clamped.contains("99991231T235959Z"));
    }

    #[test]
    fn builds_uid_batch_and_contact_sexps() {
        assert_eq!(build_uid_batch_sexp(&[]), None);
        assert_eq!(
            build_uid_batch_sexp(&["u-1".into(), "u-1".into()]),
            Some(r#"(uid? "u-1")"#.into())
        );
        assert_eq!(
            build_uid_batch_sexp(&["u-1".into(), r#"u"2"#.into()]),
            Some(r#"(or (uid? "u-1") (uid? "u\"2"))"#.into())
        );
        assert_eq!(build_contact_search_sexp(None), "#t");
        assert_eq!(build_contact_search_sexp(Some("   ")), "#t");
        assert_eq!(
            build_contact_search_sexp(Some("Ada Lovelace")),
            r#"(contains "x-evolution-any-field" "Ada Lovelace")"#
        );
        assert_eq!(
            build_contact_email_sexp("ada@example.com"),
            r#"(is "email" "ada@example.com")"#
        );
    }

    #[test]
    fn validates_eds_backend_targets_strictly() {
        assert!(
            validate_eds_backend_target(
                "/org/gnome/evolution/dataserver/Subprocess/6633/2",
                "org.gnome.evolution.dataserver.Calendar8"
            )
            .is_ok()
        );
        assert!(
            validate_eds_backend_target(
                "/org/gnome/evolution/dataserver/Subprocess/6633/2",
                ":1.62"
            )
            .is_ok()
        );
        assert!(
            validate_eds_backend_target(
                "/org/freedesktop/Secrets",
                "org.gnome.evolution.dataserver.Calendar8"
            )
            .is_err()
        );
        assert!(
            validate_eds_backend_target(
                "/org/gnome/evolution/dataserver/Subprocess/6633/2",
                "org.freedesktop.systemd1"
            )
            .is_err()
        );
        assert!(
            validate_eds_backend_target(
                "/org/gnome/evolution/dataserver/Subprocess/6633/",
                "org.gnome.evolution.dataserver.Calendar8"
            )
            .is_err()
        );
    }

    #[test]
    fn picks_highest_versioned_eds_bus_name() {
        let names = vec![
            "org.gnome.evolution.dataserver.AddressBook9".into(),
            "org.gnome.evolution.dataserver.AddressBook10".into(),
            "org.gnome.evolution.dataserver.AddressBook10.Evil".into(),
            "org.gnome.evolution.dataserver.Sources5".into(),
        ];
        assert_eq!(
            pick_eds_bus_name(
                &names,
                "org.gnome.evolution.dataserver.AddressBook",
                "org.gnome.evolution.dataserver.AddressBook10"
            ),
            "org.gnome.evolution.dataserver.AddressBook10"
        );
        assert_eq!(
            pick_eds_bus_name(
                &names,
                "org.gnome.evolution.dataserver.Calendar",
                "org.gnome.evolution.dataserver.Calendar8"
            ),
            "org.gnome.evolution.dataserver.Calendar8"
        );
    }

    #[test]
    fn parses_eds_and_http_calendar_ids() {
        assert_eq!(
            parse_eds_calendar_id("eds:system-calendar"),
            Some("system-calendar")
        );
        assert_eq!(parse_eds_calendar_id("eds:"), None);
        assert_eq!(parse_eds_calendar_id("eds:bad\nid"), None);
        assert_eq!(parse_eds_calendar_id("https://cal.example.com/"), None);
        assert!(has_eds_calendar_id_prefix("eds:system-calendar"));
        assert!(has_eds_calendar_id_prefix("  EDS:system-calendar"));
        assert!(!has_eds_calendar_id_prefix("https://cal.example.com/"));
        assert!(is_http_calendar_id("HTTPS://cal.example.com/"));
        assert!(is_http_calendar_id("http://localhost:8080/cal/"));
        assert!(!is_http_calendar_id("eds:system-calendar"));
    }
}
