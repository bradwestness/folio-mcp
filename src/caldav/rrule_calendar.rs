//! Calendar-date candidate generation helpers for RFC 5545 `RRULE` evaluation.

use chrono::{Datelike, Duration, NaiveDate, Weekday};

use crate::caldav::rrule_parse::{ByDay, RRule};
use crate::caldav::rrule_period::PeriodDates;

pub(crate) fn daily_candidates(day: NaiveDate, rule: &RRule) -> PeriodDates {
    if !matches_month(day, &rule.by_month)
        || !matches_month_day(day, &rule.by_month_day)
        || !matches_plain_weekday(day, &rule.by_day)
    {
        return PeriodDates::Empty;
    }
    PeriodDates::from_single(day).apply_by_set_pos(&rule.by_set_pos)
}

pub(crate) fn weekly_candidates(
    week_start: NaiveDate,
    start_date: NaiveDate,
    rule: &RRule,
) -> PeriodDates {
    let mut dates = [None; 7];
    let mut len = 0usize;
    for offset in 0..7 {
        let Some(day) = week_start.checked_add_signed(Duration::days(offset)) else {
            continue;
        };
        if !(1..=9999).contains(&day.year()) {
            continue;
        }
        let wd_ok = if rule.by_day.is_empty() {
            day.weekday() == start_date.weekday()
        } else {
            rule.by_day.iter().any(|bd| bd.weekday == day.weekday())
        };
        if wd_ok
            && matches_month(day, &rule.by_month)
            && matches_month_day(day, &rule.by_month_day)
            && let Some(slot) = dates.get_mut(len)
        {
            *slot = Some(day);
            len += 1;
        }
    }
    PeriodDates::from_small(dates, len).apply_by_set_pos(&rule.by_set_pos)
}

pub(crate) fn monthly_candidates(
    year: i32,
    month: u32,
    start_date: NaiveDate,
    rule: &RRule,
) -> PeriodDates {
    if !(1..=9999).contains(&year) {
        return PeriodDates::Empty;
    }
    if !rule.by_month.is_empty() && !rule.by_month.iter().any(|&m| u32::from(m) == month) {
        return PeriodDates::Empty;
    }
    let mask = month_day_mask(
        year,
        month,
        start_date.day(),
        &rule.by_day,
        &rule.by_month_day,
    );
    if mask == 0 {
        return PeriodDates::Empty;
    }
    let mut masks = [(0u32, 0u32); 12];
    masks[0] = (month, mask);
    PeriodDates::from_month_masks(year, masks, 1).apply_by_set_pos(&rule.by_set_pos)
}

pub(crate) fn yearly_candidates(year: i32, start_date: NaiveDate, rule: &RRule) -> PeriodDates {
    if !(1..=9999).contains(&year) {
        return PeriodDates::Empty;
    }
    if rule.by_month.is_empty() && !rule.by_day.is_empty() && rule.by_month_day.is_empty() {
        let words = by_day_in_year_mask(year, &rule.by_day);
        return PeriodDates::from_year_mask(year, words).apply_by_set_pos(&rule.by_set_pos);
    }

    let mut masks = [(0u32, 0u32); 12];
    let mut len = 0usize;
    if rule.by_month.is_empty() {
        let month = start_date.month();
        let mask = month_day_mask(
            year,
            month,
            start_date.day(),
            &rule.by_day,
            &rule.by_month_day,
        );
        if mask != 0 {
            masks[0] = (month, mask);
            len = 1;
        }
    } else {
        // `rule.by_month` is validated, sorted ascending, and deduplicated (1..=12).
        for &m in &rule.by_month {
            if len >= masks.len() {
                break;
            }
            let month = u32::from(m);
            let mask = month_day_mask(
                year,
                month,
                start_date.day(),
                &rule.by_day,
                &rule.by_month_day,
            );
            if mask != 0 {
                masks[len] = (month, mask);
                len += 1;
            }
        }
    }

    PeriodDates::from_month_masks(year, masks, len).apply_by_set_pos(&rule.by_set_pos)
}

pub(crate) fn week_start_for(date: NaiveDate, wkst: Weekday) -> NaiveDate {
    let cur = i64::from(date.weekday().num_days_from_monday());
    let anchor = i64::from(wkst.num_days_from_monday());
    let back = (cur - anchor).rem_euclid(7);
    date.checked_sub_signed(Duration::days(back))
        .unwrap_or(date)
}

/// Computes a `u32` bitmask of matching calendar days (`bit d` = day `d`, `1..=31`) for a single
/// `(year, month)` in `O(|by_day| + |by_month_day|)` with at most one `NaiveDate` construction.
fn month_day_mask(
    year: i32,
    month: u32,
    default_day: u32,
    by_day: &[ByDay],
    by_month_day: &[i8],
) -> u32 {
    let dim = days_in_month(year, month);
    if dim == 0 {
        return 0;
    }
    if by_month_day.is_empty() && by_day.is_empty() {
        return if (1..=dim).contains(&default_day) {
            1u32 << default_day
        } else {
            0
        };
    }

    let mut mask = if by_month_day.is_empty() {
        u32::MAX
    } else {
        by_month_day_mask(dim, by_month_day)
    };
    if mask == 0 {
        return 0;
    }

    if !by_day.is_empty() {
        let Some(first) = NaiveDate::from_ymd_opt(year, month, 1) else {
            return 0;
        };
        let first_wd = first.weekday().num_days_from_monday();
        mask &= by_day_in_month_mask(first_wd, dim, by_day);
    }
    mask
}

fn by_month_day_mask(dim: u32, by_month_day: &[i8]) -> u32 {
    let mut mask = 0u32;
    for &md in by_month_day {
        if let Some(day) = resolve_month_day_num(dim, md) {
            mask |= 1u32 << day;
        }
    }
    mask
}

fn by_day_in_month_mask(first_wd: u32, dim: u32, by_day: &[ByDay]) -> u32 {
    let mut mask = 0u32;
    for bd in by_day {
        let target_wd = bd.weekday.num_days_from_monday();
        let first_day = 1 + (target_wd + 7 - first_wd) % 7;
        let count = (dim - first_day) / 7 + 1;
        match bd.ord {
            None => {
                let mut day = first_day;
                while day <= dim {
                    mask |= 1u32 << day;
                    day += 7;
                }
            }
            Some(n) if n > 0 => {
                let idx = u32::from(n.unsigned_abs()) - 1;
                if idx < count {
                    mask |= 1u32 << (first_day + idx * 7);
                }
            }
            Some(n) if n < 0 => {
                let back = u32::from(n.unsigned_abs());
                if back <= count {
                    mask |= 1u32 << (first_day + (count - back) * 7);
                }
            }
            Some(_) => {}
        }
    }
    mask
}

/// Computes a 384-bit (`[u64; 6]`) day-of-year bitmask (`bit doy` = 0-based ordinal day `0..366`)
/// for `FREQ=YEARLY;BYDAY=...` without allocating or sorting.
fn by_day_in_year_mask(year: i32, by_day: &[ByDay]) -> [u64; 6] {
    let mut words = [0u64; 6];
    let Some(first) = NaiveDate::from_ymd_opt(year, 1, 1) else {
        return words;
    };
    let total_days: u32 = if is_leap_year(year) { 366 } else { 365 };
    let first_wd = first.weekday().num_days_from_monday();
    for bd in by_day {
        let target_wd = bd.weekday.num_days_from_monday();
        let first_offset = (target_wd + 7 - first_wd) % 7;
        let count = (total_days - 1 - first_offset) / 7 + 1;
        match bd.ord {
            None => {
                let mut doy = first_offset;
                while doy < total_days {
                    set_year_bit(&mut words, doy);
                    doy += 7;
                }
            }
            Some(n) if n > 0 => {
                let idx = u32::from(n.unsigned_abs()) - 1;
                if idx < count {
                    set_year_bit(&mut words, first_offset + idx * 7);
                }
            }
            Some(n) if n < 0 => {
                let back = u32::from(n.unsigned_abs());
                if back <= count {
                    set_year_bit(&mut words, first_offset + (count - back) * 7);
                }
            }
            Some(_) => {}
        }
    }
    words
}

fn set_year_bit(words: &mut [u64; 6], doy: u32) {
    if let Some(w) = words.get_mut((doy / 64) as usize) {
        *w |= 1u64 << (doy % 64);
    }
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn resolve_month_day_num(dim: u32, md: i8) -> Option<u32> {
    let day = match md.cmp(&0) {
        std::cmp::Ordering::Greater => u32::from(md.unsigned_abs()),
        std::cmp::Ordering::Less => {
            let back = u32::from(md.unsigned_abs());
            if back > dim {
                return None;
            }
            dim + 1 - back
        }
        std::cmp::Ordering::Equal => return None,
    };
    (1..=dim).contains(&day).then_some(day)
}

fn matches_month(day: NaiveDate, by_month: &[u8]) -> bool {
    by_month.is_empty() || by_month.iter().any(|&m| u32::from(m) == day.month())
}

fn matches_month_day(day: NaiveDate, by_month_day: &[i8]) -> bool {
    if by_month_day.is_empty() {
        return true;
    }
    let dim = days_in_month(day.year(), day.month());
    let target = day.day();
    by_month_day
        .iter()
        .any(|&md| resolve_month_day_num(dim, md) == Some(target))
}

fn matches_plain_weekday(day: NaiveDate, by_day: &[ByDay]) -> bool {
    by_day.is_empty() || by_day.iter().any(|bd| bd.weekday == day.weekday())
}
