//! RFC 5545 iCalendar date/time and `DURATION` parsing and arithmetic.

use chrono::{
    DateTime, Datelike, Duration, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc,
};
use chrono_tz::Tz;

use crate::caldav::tz::{extract_tzid_param, resolve_local_in_tz};

/// Half-open UTC query window `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TimeWindow {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

/// Maximum event duration span in days (10 years) to prevent arithmetic overflow.
pub(crate) const MAX_SPAN_DAYS: i64 = 3_660;
/// Maximum event duration span in seconds (10 years).
pub(crate) const MAX_SPAN_SECS: i64 = MAX_SPAN_DAYS * 86_400;

/// Parsed RFC 5545 iCalendar date or date-time value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IcalDateTime {
    /// All-day calendar date (`VALUE=DATE`, e.g. `20261208`).
    Date(NaiveDate),
    /// UTC timestamp (`20261208T150000Z`).
    Utc(DateTime<Utc>),
    /// Local wall-clock time anchored to a known IANA timezone (`TZID=America/Chicago`).
    Zoned {
        naive: NaiveDateTime,
        tz: Tz,
        raw_tzid: String,
    },
    /// Floating local time or unrecognized `TZID`.
    Floating {
        naive: NaiveDateTime,
        raw_tzid: Option<String>,
    },
}

/// Canonical key for matching `EXDATE` and `RECURRENCE-ID` against generated occurrences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RecurrenceKey {
    /// All-day date match.
    Date(NaiveDate),
    /// Exact UTC instant match (covers `Utc` and `Zoned`).
    Instant(DateTime<Utc>),
    /// Floating local wall-clock match.
    Floating(NaiveDateTime),
}

/// Non-negative duration of a `VEVENT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventSpan {
    /// Whole calendar days (used for all-day `VALUE=DATE` events).
    Days(i64),
    /// Exact elapsed duration (used for timed events).
    Exact(Duration),
}

impl IcalDateTime {
    /// Parses an RFC 5545 `DATE` or `DATE-TIME` value with its property parameters.
    #[must_use]
    pub(crate) fn parse(raw: &str, params: &[&str]) -> Option<Self> {
        Self::parse_with_tz_resolver(raw, || extract_tzid_param(params))
    }

    /// Parses an RFC 5545 `DATE` or `DATE-TIME` value, invoking `resolve_tz` only if the value
    /// is a valid 15-byte non-UTC `DATE-TIME`.
    #[must_use]
    pub(crate) fn parse_with_tz_resolver<F>(raw: &str, resolve_tz: F) -> Option<Self>
    where
        F: FnOnce() -> Option<(String, Option<Tz>)>,
    {
        let v = raw.trim();
        let bytes = v.as_bytes();

        if bytes.len() == 8 && bytes.iter().all(u8::is_ascii_digit) {
            let date = parse_ymd(&v[0..4], &v[4..6], &v[6..8])?;
            return Some(Self::Date(date));
        }

        let is_utc = bytes.len() == 16 && matches!(bytes[15], b'Z' | b'z');
        if (bytes.len() == 15 || is_utc)
            && matches!(bytes[8], b'T' | b't')
            && bytes[..8].iter().all(u8::is_ascii_digit)
            && bytes[9..15].iter().all(u8::is_ascii_digit)
        {
            let date = parse_ymd(&v[0..4], &v[4..6], &v[6..8])?;
            let time = parse_hms(&v[9..11], &v[11..13], &v[13..15])?;
            let naive = date.and_time(time);
            if is_utc {
                return Some(Self::Utc(naive.and_utc()));
            }
            if let Some((raw_tzid, resolved)) = resolve_tz() {
                if let Some(tz) = resolved {
                    return Some(Self::Zoned {
                        naive,
                        tz,
                        raw_tzid,
                    });
                }
                return Some(Self::Floating {
                    naive,
                    raw_tzid: Some(raw_tzid),
                });
            }
            return Some(Self::Floating {
                naive,
                raw_tzid: None,
            });
        }

        None
    }

    /// Returns `false` if this is a `Zoned` timestamp falling inside a DST spring-forward gap.
    #[must_use]
    pub(crate) fn exists_in_tz(&self) -> bool {
        match self {
            Self::Zoned { naive, tz, .. } => {
                !matches!(tz.from_local_datetime(naive), LocalResult::None)
            }
            Self::Date(_) | Self::Utc(_) | Self::Floating { .. } => true,
        }
    }

    /// Allocation-free check of whether projecting `self` onto `date` falls outside a DST gap.
    #[must_use]
    pub(crate) fn date_exists_in_tz(&self, date: NaiveDate) -> bool {
        match self {
            Self::Zoned { naive, tz, .. } => {
                let target = date.and_time(naive.time());
                !matches!(tz.from_local_datetime(&target), LocalResult::None)
            }
            Self::Date(_) | Self::Utc(_) | Self::Floating { .. } => true,
        }
    }

    /// Returns `true` if this is an all-day `DATE` value.
    #[must_use]
    pub(crate) const fn is_date(&self) -> bool {
        matches!(self, Self::Date(_))
    }

    /// Returns the local calendar date component.
    #[must_use]
    pub(crate) fn local_date(&self) -> NaiveDate {
        match self {
            Self::Date(d) => *d,
            Self::Utc(dt) => dt.date_naive(),
            Self::Zoned { naive, .. } | Self::Floating { naive, .. } => naive.date(),
        }
    }

    /// Returns the local wall-clock time component (`00:00:00` for `Date`).
    #[must_use]
    pub(crate) fn local_time(&self) -> NaiveTime {
        match self {
            Self::Date(_) => NaiveTime::MIN,
            Self::Utc(dt) => dt.time(),
            Self::Zoned { naive, .. } | Self::Floating { naive, .. } => naive.time(),
        }
    }

    /// Projects this value onto a new local calendar `date`, preserving wall-clock time and zone.
    #[must_use]
    pub(crate) fn with_local_date(&self, date: NaiveDate) -> Option<Self> {
        if !(1..=9999).contains(&date.year()) {
            return None;
        }
        Some(match self {
            Self::Date(_) => Self::Date(date),
            Self::Utc(dt) => Self::Utc(date.and_time(dt.time()).and_utc()),
            Self::Zoned { tz, raw_tzid, .. } => Self::Zoned {
                naive: date.and_time(self.local_time()),
                tz: *tz,
                raw_tzid: raw_tzid.clone(),
            },
            Self::Floating { raw_tzid, .. } => Self::Floating {
                naive: date.and_time(self.local_time()),
                raw_tzid: raw_tzid.clone(),
            },
        })
    }

    /// Resolves this date/time to a UTC instant for window intersection and chronological sorting.
    #[must_use]
    pub(crate) fn to_utc_instant(&self) -> DateTime<Utc> {
        match self {
            Self::Date(d) => d.and_time(NaiveTime::MIN).and_utc(),
            Self::Utc(dt) => *dt,
            Self::Zoned { naive, tz, .. } => resolve_local_in_tz(*tz, *naive),
            Self::Floating { naive, .. } => naive.and_utc(),
        }
    }

    /// Returns the canonical recurrence matching key for `EXDATE` and `RECURRENCE-ID`.
    #[must_use]
    pub(crate) fn recurrence_key(&self) -> RecurrenceKey {
        match self {
            Self::Date(d) => RecurrenceKey::Date(*d),
            Self::Utc(dt) => RecurrenceKey::Instant(*dt),
            Self::Zoned { naive, tz, .. } => {
                RecurrenceKey::Instant(resolve_local_in_tz(*tz, *naive))
            }
            Self::Floating { naive, .. } => RecurrenceKey::Floating(*naive),
        }
    }

    /// Resolves `self + span` directly to a UTC instant without losing DST fall-back offsets.
    #[must_use]
    pub(crate) fn end_utc_instant(&self, span: EventSpan) -> DateTime<Utc> {
        match self {
            Self::Date(d) => {
                let days = match span {
                    EventSpan::Days(days) => days.clamp(0, MAX_SPAN_DAYS),
                    EventSpan::Exact(dur) => {
                        let secs = dur.num_seconds().clamp(0, MAX_SPAN_SECS);
                        ((secs + 86_399) / 86_400).clamp(0, MAX_SPAN_DAYS)
                    }
                };
                d.checked_add_signed(Duration::days(days))
                    .filter(|end| (1..=9999).contains(&end.year()))
                    .map_or_else(
                        || d.and_time(NaiveTime::MIN).and_utc(),
                        |end| end.and_time(NaiveTime::MIN).and_utc(),
                    )
            }
            Self::Utc(_) | Self::Zoned { .. } | Self::Floating { .. } => {
                let start_utc = self.to_utc_instant();
                start_utc
                    .checked_add_signed(span.as_exact_duration())
                    .filter(|end| (1..=9999).contains(&end.year()))
                    .unwrap_or(start_utc)
            }
        }
    }

    /// Applies an `EventSpan` to produce the corresponding end date/time.
    #[must_use]
    pub(crate) fn apply_span(&self, span: EventSpan) -> Option<Self> {
        match (self, span) {
            (Self::Date(d), EventSpan::Days(days)) => {
                let end = d.checked_add_signed(Duration::days(days.clamp(0, MAX_SPAN_DAYS)))?;
                (1..=9999).contains(&end.year()).then_some(Self::Date(end))
            }
            (Self::Date(d), EventSpan::Exact(dur)) => {
                let secs = dur.num_seconds().clamp(0, MAX_SPAN_SECS);
                let days = (secs + 86_399) / 86_400;
                let end = d.checked_add_signed(Duration::days(days.clamp(0, MAX_SPAN_DAYS)))?;
                (1..=9999).contains(&end.year()).then_some(Self::Date(end))
            }
            (Self::Utc(dt), span_val) => {
                let dur = span_val.as_exact_duration();
                let end = dt.checked_add_signed(dur)?;
                (1..=9999).contains(&end.year()).then_some(Self::Utc(end))
            }
            (Self::Zoned { tz, raw_tzid, .. }, span_val) => {
                let dur = span_val.as_exact_duration();
                let end_utc = self.to_utc_instant().checked_add_signed(dur)?;
                let end_local = end_utc.with_timezone(tz).naive_local();
                (1..=9999).contains(&end_local.year()).then(|| Self::Zoned {
                    naive: end_local,
                    tz: *tz,
                    raw_tzid: raw_tzid.clone(),
                })
            }
            (Self::Floating { naive, raw_tzid }, span_val) => {
                let dur = span_val.as_exact_duration();
                let end = naive.checked_add_signed(dur)?;
                (1..=9999).contains(&end.year()).then(|| Self::Floating {
                    naive: end,
                    raw_tzid: raw_tzid.clone(),
                })
            }
        }
    }

    /// Formats this date/time matching `folio-mcp`'s display convention.
    #[must_use]
    pub(crate) fn format_display(&self) -> String {
        match self {
            Self::Date(d) => d.format("%Y-%m-%d").to_string(),
            Self::Utc(dt) => dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            Self::Zoned {
                naive, raw_tzid, ..
            } => format!("{} [{raw_tzid}]", naive.format("%Y-%m-%dT%H:%M:%S")),
            Self::Floating {
                naive,
                raw_tzid: Some(tz),
            } => format!("{} [{tz}]", naive.format("%Y-%m-%dT%H:%M:%S")),
            Self::Floating {
                naive,
                raw_tzid: None,
            } => naive.format("%Y-%m-%dT%H:%M:%S").to_string(),
        }
    }
}

impl EventSpan {
    /// Returns this span as an exact `chrono::Duration` (clamped to `MAX_SPAN_SECS`).
    #[must_use]
    pub(crate) fn as_exact_duration(self) -> Duration {
        match self {
            Self::Days(d) => Duration::days(d.clamp(0, MAX_SPAN_DAYS)),
            Self::Exact(dur) => {
                let secs = dur.num_seconds().clamp(0, MAX_SPAN_SECS);
                Duration::seconds(secs)
            }
        }
    }

    /// Returns `true` if this span has zero length.
    #[must_use]
    pub(crate) fn is_zero(self) -> bool {
        match self {
            Self::Days(d) => d <= 0,
            Self::Exact(dur) => dur <= Duration::zero(),
        }
    }
}

/// Computes the effective event span from `DTSTART`, optional `DTEND`, and optional `DURATION`.
#[must_use]
pub(crate) fn compute_event_span(
    start: &IcalDateTime,
    end: Option<&IcalDateTime>,
    duration: Option<EventSpan>,
) -> EventSpan {
    if let Some(end_dt) = end {
        return if let (IcalDateTime::Date(s), IcalDateTime::Date(e)) = (start, end_dt) {
            let days = (*e - *s).num_days().clamp(0, MAX_SPAN_DAYS);
            EventSpan::Days(days)
        } else {
            let secs = (end_dt.to_utc_instant() - start.to_utc_instant())
                .num_seconds()
                .clamp(0, MAX_SPAN_SECS);
            EventSpan::Exact(Duration::seconds(secs))
        };
    }
    if let Some(dur) = duration {
        return if start.is_date() {
            match dur {
                EventSpan::Days(d) => EventSpan::Days(d.clamp(0, MAX_SPAN_DAYS)),
                EventSpan::Exact(e) => {
                    let secs = e.num_seconds().clamp(0, MAX_SPAN_SECS);
                    EventSpan::Days(((secs + 86_399) / 86_400).clamp(0, MAX_SPAN_DAYS))
                }
            }
        } else {
            EventSpan::Exact(dur.as_exact_duration())
        };
    }
    if start.is_date() {
        EventSpan::Days(1)
    } else {
        EventSpan::Exact(Duration::zero())
    }
}

/// Returns `true` if an occurrence `[start, start + span)` intersects `[win_start, win_end)`.
#[must_use]
pub(crate) fn intersects_window(
    start: &IcalDateTime,
    span: EventSpan,
    win_start: DateTime<Utc>,
    win_end: DateTime<Utc>,
) -> bool {
    let occ_start = start.to_utc_instant();
    let occ_end = start.end_utc_instant(span);
    if occ_end > occ_start {
        occ_end > win_start && occ_start < win_end
    } else {
        occ_start >= win_start && occ_start < win_end
    }
}

/// Parses a non-negative RFC 5545 `DURATION` (e.g. `PT1H30M`, `P1D`, `P2W`).
#[must_use]
pub(crate) fn parse_ical_duration(raw: &str) -> Option<EventSpan> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 || !s.is_ascii() {
        return None;
    }
    let rest = if let Some(stripped) = s.strip_prefix('+') {
        stripped
    } else if s.starts_with('-') {
        return None;
    } else {
        s
    };
    let mut body = rest.strip_prefix('P').or_else(|| rest.strip_prefix('p'))?;
    if body.is_empty() {
        return None;
    }

    let mut days: i64 = 0;
    let mut secs: i64 = 0;
    let mut in_time = false;
    let mut saw_time_part = false;
    let mut saw_any = false;

    while !body.is_empty() {
        if let Some(after_t) = body.strip_prefix('T').or_else(|| body.strip_prefix('t')) {
            if in_time || after_t.is_empty() {
                return None;
            }
            in_time = true;
            body = after_t;
            continue;
        }
        let digit_end = body
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .filter(|&i| i > 0)?;
        let num: i64 = body[..digit_end].parse().ok()?;
        let unit = body.as_bytes().get(digit_end)?.to_ascii_uppercase();
        body = body.get(digit_end + 1..)?;
        saw_any = true;

        match (in_time, unit) {
            (false, b'W') => {
                days = days.saturating_add(num.saturating_mul(7));
            }
            (false, b'D') => {
                days = days.saturating_add(num);
            }
            (true, b'H') => {
                saw_time_part = true;
                secs = secs.saturating_add(num.saturating_mul(3_600));
            }
            (true, b'M') => {
                saw_time_part = true;
                secs = secs.saturating_add(num.saturating_mul(60));
            }
            (true, b'S') => {
                saw_time_part = true;
                secs = secs.saturating_add(num);
            }
            _ => return None,
        }
    }

    if !saw_any {
        return None;
    }
    if !saw_time_part {
        return Some(EventSpan::Days(days.clamp(0, MAX_SPAN_DAYS)));
    }
    let total_secs = days
        .saturating_mul(86_400)
        .saturating_add(secs)
        .clamp(0, MAX_SPAN_SECS);
    Some(EventSpan::Exact(Duration::seconds(total_secs)))
}

fn parse_ymd(y: &str, m: &str, d: &str) -> Option<NaiveDate> {
    let year: i32 = y.parse().ok()?;
    if !(1..=9999).contains(&year) {
        return None;
    }
    let month: u32 = m.parse().ok()?;
    let day: u32 = d.parse().ok()?;
    NaiveDate::from_ymd_opt(year, month, day)
}

fn parse_hms(h: &str, m: &str, s: &str) -> Option<NaiveTime> {
    let hour: u32 = h.parse().ok()?;
    let min: u32 = m.parse().ok()?;
    let raw_sec: u32 = s.parse().ok()?;
    let sec = if raw_sec == 60 { 59 } else { raw_sec };
    NaiveTime::from_hms_opt(hour, min, sec)
}
