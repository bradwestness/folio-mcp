//! RFC 5545 `TZID` resolution (IANA + common Windows aliases) and DST wall-clock mapping.

use std::str::FromStr;

use chrono::{DateTime, Duration, LocalResult, NaiveDateTime, Offset as _, TimeZone, Utc};
use chrono_tz::Tz;

use crate::sanitize::sanitize_single_line;
use crate::webdav::content_line::find_param;

/// Extracts, sanitizes, and resolves an optional `TZID` parameter from a content line.
#[must_use]
pub(crate) fn extract_tzid_param(params: &[&str]) -> Option<(String, Option<Tz>)> {
    let raw_tzid = find_param(params, "TZID")
        .map(|tz| sanitize_single_line(tz, 128))
        .filter(|tz| !tz.is_empty())?;
    let resolved = resolve_tzid(&raw_tzid);
    Some((raw_tzid, resolved))
}

/// Resolves an iCalendar `TZID` string (IANA name or common Windows alias) to a `chrono_tz::Tz`.
#[must_use]
pub(crate) fn resolve_tzid(raw: &str) -> Option<Tz> {
    let trimmed = raw.trim().trim_start_matches('/');
    if let Ok(tz) = Tz::from_str(trimmed) {
        return Some(tz);
    }
    match trimmed {
        "UTC" | "GMT" | "Etc/UTC" | "Etc/GMT" | "Coordinated Universal Time" => Some(Tz::UTC),
        "Eastern Standard Time" | "US/Eastern" => Some(Tz::America__New_York),
        "Central Standard Time" | "US/Central" => Some(Tz::America__Chicago),
        "Mountain Standard Time" | "US/Mountain" => Some(Tz::America__Denver),
        "US Mountain Standard Time" => Some(Tz::America__Phoenix),
        "Pacific Standard Time" | "US/Pacific" => Some(Tz::America__Los_Angeles),
        "Alaskan Standard Time" | "US/Alaska" => Some(Tz::America__Anchorage),
        "Hawaiian Standard Time" | "US/Hawaii" => Some(Tz::Pacific__Honolulu),
        "GMT Standard Time" | "Europe/London" => Some(Tz::Europe__London),
        "W. Europe Standard Time" | "Central European Standard Time" => Some(Tz::Europe__Berlin),
        "Romance Standard Time" => Some(Tz::Europe__Paris),
        "India Standard Time" => Some(Tz::Asia__Kolkata),
        "China Standard Time" => Some(Tz::Asia__Shanghai),
        "Tokyo Standard Time" => Some(Tz::Asia__Tokyo),
        "AUS Eastern Standard Time" => Some(Tz::Australia__Sydney),
        _ => None,
    }
}

/// Resolves a local `NaiveDateTime` in `tz`, handling DST gaps and fall-back overlaps per RFC 5545 §3.3.5.
#[must_use]
pub(crate) fn resolve_local_in_tz(tz: Tz, naive: NaiveDateTime) -> DateTime<Utc> {
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => dt.with_timezone(&Utc),
        LocalResult::Ambiguous(earliest, _) => earliest.with_timezone(&Utc),
        LocalResult::None => {
            // RFC 5545 §3.3.5: interpret nonexistent local time using the UTC offset
            // in effect immediately before the spring-forward gap.
            for back_hours in [3, 6, 24, 48] {
                if let Some(before) = naive.checked_sub_signed(Duration::hours(back_hours)) {
                    let pre_gap = match tz.from_local_datetime(&before) {
                        LocalResult::Single(dt) => Some(dt.offset().fix()),
                        LocalResult::Ambiguous(earliest, _) => Some(earliest.offset().fix()),
                        LocalResult::None => None,
                    };
                    if let Some(fixed_offset) = pre_gap
                        && let LocalResult::Single(resolved) =
                            fixed_offset.from_local_datetime(&naive)
                    {
                        return resolved.with_timezone(&Utc);
                    }
                }
            }
            naive.and_utc()
        }
    }
}
