//! RFC 5545 `RRULE` parser and validated AST types.

use chrono::Weekday;

use crate::caldav::datetime::IcalDateTime;

const MAX_INTERVAL: u32 = 10_000;
const MAX_COUNT: usize = 100_000;
const MAX_RULE_LIST_ITEMS: usize = 64;

/// Supported RFC 5545 recurrence frequencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Freq {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

/// A `BYDAY` specifier (e.g. `MO`, `2TU`, `-1FR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ByDay {
    pub ord: Option<i8>,
    pub weekday: Weekday,
}

/// Parsed RFC 5545 `RRULE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RRule {
    pub freq: Freq,
    pub interval: u32,
    pub count: Option<usize>,
    pub until: Option<IcalDateTime>,
    pub by_day: Vec<ByDay>,
    pub by_month_day: Vec<i8>,
    pub by_month: Vec<u8>,
    pub by_set_pos: Vec<i16>,
    pub wkst: Weekday,
}

/// Parses an RFC 5545 `RRULE` value string.
///
/// Returns `None` for malformed rules or unsupported clauses (e.g. `FREQ=HOURLY`, `BYHOUR`) so
/// callers can fail closed to the unexpanded master event without emitting incorrect instances.
#[must_use]
pub(crate) fn parse_rrule(raw: &str) -> Option<RRule> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }

    let mut freq: Option<Freq> = None;
    let mut interval: Option<u32> = None;
    let mut count: Option<usize> = None;
    let mut until: Option<IcalDateTime> = None;
    let mut by_day: Option<Vec<ByDay>> = None;
    let mut by_month_day: Option<Vec<i8>> = None;
    let mut by_month: Option<Vec<u8>> = None;
    let mut by_set_pos: Option<Vec<i16>> = None;
    let mut wkst: Option<Weekday> = None;

    for part in trimmed.split(';') {
        if part.is_empty() {
            continue;
        }
        let (key, val) = part.split_once('=')?;
        let key_up = key.trim().to_ascii_uppercase();
        let val = val.trim();
        if val.is_empty() {
            return None;
        }

        match key_up.as_str() {
            "FREQ" if freq.is_none() => {
                freq = Some(parse_freq(val)?);
            }
            "INTERVAL" if interval.is_none() => {
                let n: u32 = val.parse().ok()?;
                if !(1..=MAX_INTERVAL).contains(&n) {
                    return None;
                }
                interval = Some(n);
            }
            "COUNT" if count.is_none() => {
                let n: usize = val.parse().ok()?;
                if !(1..=MAX_COUNT).contains(&n) {
                    return None;
                }
                count = Some(n);
            }
            "UNTIL" if until.is_none() => {
                until = Some(IcalDateTime::parse(val, &[])?);
            }
            "BYDAY" if by_day.is_none() => {
                by_day = Some(parse_by_day_list(val)?);
            }
            "BYMONTHDAY" if by_month_day.is_none() => {
                by_month_day = Some(parse_i8_list(val, -31, 31)?);
            }
            "BYMONTH" if by_month.is_none() => {
                let raw_months = parse_i8_list(val, 1, 12)?;
                by_month = Some(
                    raw_months
                        .into_iter()
                        .filter_map(|m| u8::try_from(m).ok())
                        .collect(),
                );
            }
            "BYSETPOS" if by_set_pos.is_none() => {
                by_set_pos = Some(parse_i16_list(val, -366, 366)?);
            }
            "WKST" if wkst.is_none() => {
                wkst = Some(parse_weekday(val)?);
            }
            _ => return None,
        }
    }

    let freq = freq?;
    validate_and_normalize_rrule(RRule {
        freq,
        interval: interval.unwrap_or(1),
        count,
        until,
        by_day: by_day.unwrap_or_default(),
        by_month_day: by_month_day.unwrap_or_default(),
        by_month: by_month.unwrap_or_default(),
        by_set_pos: by_set_pos.unwrap_or_default(),
        wkst: wkst.unwrap_or(Weekday::Mon),
    })
}

fn validate_and_normalize_rrule(mut rule: RRule) -> Option<RRule> {
    // RFC 5545 §3.3.10: UNTIL and COUNT MUST NOT both occur in the same RRULE.
    if rule.count.is_some() && rule.until.is_some() {
        return None;
    }
    // RFC 5545 §3.3.10: Numeric BYDAY ordinals are only valid for MONTHLY and YEARLY rules,
    // and within a month (MONTHLY or YEARLY with BYMONTH) a weekday occurs at most 5 times.
    if matches!(rule.freq, Freq::Daily | Freq::Weekly)
        && rule.by_day.iter().any(|bd| bd.ord.is_some())
    {
        return None;
    }
    if (rule.freq == Freq::Monthly || (rule.freq == Freq::Yearly && !rule.by_month.is_empty()))
        && rule
            .by_day
            .iter()
            .any(|bd| bd.ord.is_some_and(|n| !(-5..=5).contains(&n)))
    {
        return None;
    }

    // Deduplicate all BY* lists so pathological duplicate clauses cannot multiply evaluation work.
    rule.by_day
        .sort_unstable_by_key(|bd| (bd.ord, bd.weekday.num_days_from_monday()));
    rule.by_day.dedup();
    rule.by_month_day.sort_unstable();
    rule.by_month_day.dedup();
    rule.by_month.sort_unstable();
    rule.by_month.dedup();
    rule.by_set_pos.sort_unstable();
    rule.by_set_pos.dedup();

    Some(rule)
}

fn parse_freq(raw: &str) -> Option<Freq> {
    match raw.to_ascii_uppercase().as_str() {
        "DAILY" => Some(Freq::Daily),
        "WEEKLY" => Some(Freq::Weekly),
        "MONTHLY" => Some(Freq::Monthly),
        "YEARLY" => Some(Freq::Yearly),
        _ => None,
    }
}

fn parse_by_day_list(raw: &str) -> Option<Vec<ByDay>> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        if out.len() >= MAX_RULE_LIST_ITEMS {
            return None;
        }
        let s = item.trim();
        if s.len() < 2 || !s.is_ascii() {
            return None;
        }
        let (ord_str, wd_str) = s.split_at(s.len() - 2);
        let weekday = parse_weekday(wd_str)?;
        let ord = if ord_str.is_empty() {
            None
        } else {
            let n: i8 = ord_str.parse().ok()?;
            if n == 0 || !(-53..=53).contains(&n) {
                return None;
            }
            Some(n)
        };
        out.push(ByDay { ord, weekday });
    }
    (!out.is_empty()).then_some(out)
}

fn parse_i8_list(raw: &str, min: i8, max: i8) -> Option<Vec<i8>> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        if out.len() >= MAX_RULE_LIST_ITEMS {
            return None;
        }
        let n: i8 = item.trim().parse().ok()?;
        if n == 0 || !(min..=max).contains(&n) {
            return None;
        }
        out.push(n);
    }
    (!out.is_empty()).then_some(out)
}

fn parse_i16_list(raw: &str, min: i16, max: i16) -> Option<Vec<i16>> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        if out.len() >= MAX_RULE_LIST_ITEMS {
            return None;
        }
        let n: i16 = item.trim().parse().ok()?;
        if n == 0 || !(min..=max).contains(&n) {
            return None;
        }
        out.push(n);
    }
    (!out.is_empty()).then_some(out)
}

fn parse_weekday(raw: &str) -> Option<Weekday> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "MO" => Some(Weekday::Mon),
        "TU" => Some(Weekday::Tue),
        "WE" => Some(Weekday::Wed),
        "TH" => Some(Weekday::Thu),
        "FR" => Some(Weekday::Fri),
        "SA" => Some(Weekday::Sat),
        "SU" => Some(Weekday::Sun),
        _ => None,
    }
}
