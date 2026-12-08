//! Compact, lazy candidate-date storage for a single RFC 5545 `RRULE` period.
//!
//! Uses stack arrays and bitmasks for standard `DAILY`, `WEEKLY`, `MONTHLY`, and `YEARLY` rules
//! so truncated or budgeted expansions avoid materializing or sorting unused dates.

use std::cmp::Ordering;

use chrono::{Datelike, NaiveDate};

/// Ascending sequence of candidate calendar dates for one recurrence period.
pub(crate) enum PeriodDates {
    Empty,
    Small {
        dates: [Option<NaiveDate>; 7],
        len: usize,
        idx: usize,
    },
    MonthMasks {
        year: i32,
        masks: [(u32, u32); 12],
        len: usize,
        slot: usize,
    },
    YearMask {
        year: i32,
        words: [u64; 6],
        word_idx: usize,
    },
    List(std::vec::IntoIter<NaiveDate>),
}

impl PeriodDates {
    /// Constructs a single-date period candidate set without heap allocation.
    #[must_use]
    pub(crate) fn from_single(day: NaiveDate) -> Self {
        let mut dates = [None; 7];
        dates[0] = Some(day);
        Self::Small {
            dates,
            len: 1,
            idx: 0,
        }
    }

    /// Constructs a small (up to 7 dates) ascending candidate set without heap allocation.
    #[must_use]
    pub(crate) fn from_small(dates: [Option<NaiveDate>; 7], len: usize) -> Self {
        let len = len.min(dates.len());
        if len == 0 {
            Self::Empty
        } else {
            Self::Small { dates, len, idx: 0 }
        }
    }

    /// Constructs a bitmask-backed candidate set for up to 12 ascending `(month, day_mask)` pairs.
    #[must_use]
    pub(crate) fn from_month_masks(year: i32, masks: [(u32, u32); 12], len: usize) -> Self {
        let len = len.min(masks.len());
        if len == 0 {
            Self::Empty
        } else {
            Self::MonthMasks {
                year,
                masks,
                len,
                slot: 0,
            }
        }
    }

    /// Constructs a 384-bit (`[u64; 6]`) day-of-year bitmask candidate set without sorting.
    #[must_use]
    pub(crate) fn from_year_mask(year: i32, words: [u64; 6]) -> Self {
        if words == [0u64; 6] {
            Self::Empty
        } else {
            Self::YearMask {
                year,
                words,
                word_idx: 0,
            }
        }
    }

    fn from_vec(dates: Vec<NaiveDate>) -> Self {
        if dates.is_empty() {
            Self::Empty
        } else {
            Self::List(dates.into_iter())
        }
    }

    /// Returns `true` if `target` is contained in the remaining candidates of this period.
    #[must_use]
    pub(crate) fn contains(&self, target: NaiveDate) -> bool {
        match self {
            Self::Empty => false,
            Self::Small { dates, len, idx } => dates[*idx..*len].contains(&Some(target)),
            Self::MonthMasks {
                year,
                masks,
                len,
                slot,
            } => {
                if target.year() != *year {
                    return false;
                }
                let target_month = target.month();
                let bit = 1u32 << target.day();
                masks[*slot..*len]
                    .iter()
                    .any(|&(month, mask)| month == target_month && (mask & bit) != 0)
            }
            Self::YearMask {
                year,
                words,
                word_idx,
            } => {
                if target.year() != *year {
                    return false;
                }
                let doy = target.ordinal0();
                let w = (doy / 64) as usize;
                w >= *word_idx && w < words.len() && (words[w] & (1u64 << (doy % 64))) != 0
            }
            Self::List(iter) => iter.as_slice().binary_search(&target).is_ok(),
        }
    }

    /// Advances past all candidates strictly earlier than `min_date` in `O(1)` for bitmasks.
    pub(crate) fn skip_before(&mut self, min_date: NaiveDate) {
        match self {
            Self::Empty => {}
            Self::Small { dates, len, idx } => {
                while *idx < *len && dates[*idx].is_none_or(|d| d < min_date) {
                    *idx += 1;
                }
            }
            Self::MonthMasks {
                year,
                masks,
                len,
                slot,
            } => skip_month_masks_before(*year, masks, *len, slot, min_date),
            Self::YearMask {
                year,
                words,
                word_idx,
            } => skip_year_mask_before(*year, words, word_idx, min_date),
            Self::List(iter) => {
                let skip = iter.as_slice().partition_point(|&d| d < min_date);
                if skip > 0 {
                    let _ = iter.nth(skip - 1);
                }
            }
        }
    }

    /// Filters this period's candidates by `BYSETPOS` without materializing unselected dates.
    #[must_use]
    pub(crate) fn apply_by_set_pos(self, positions: &[i16]) -> Self {
        if positions.is_empty() {
            return self;
        }
        let total = self.remaining_len();
        if total == 0 {
            return Self::Empty;
        }
        let mut out = Vec::new();
        for &pos in positions {
            if let Some(i) = resolve_set_pos_index(pos, total)
                && let Some(d) = self.nth_date(i)
            {
                out.push(d);
            }
        }
        out.sort_unstable();
        out.dedup();
        Self::from_vec(out)
    }

    fn remaining_len(&self) -> u32 {
        match self {
            Self::Empty => 0,
            Self::Small { len, idx, .. } => u32::try_from(len.saturating_sub(*idx)).unwrap_or(0),
            Self::MonthMasks {
                masks, len, slot, ..
            } => masks[*slot..*len]
                .iter()
                .map(|&(_, m)| m.count_ones())
                .sum(),
            Self::YearMask {
                words, word_idx, ..
            } => words[*word_idx..].iter().map(|w| w.count_ones()).sum(),
            Self::List(iter) => u32::try_from(iter.as_slice().len()).unwrap_or(u32::MAX),
        }
    }

    fn nth_date(&self, mut idx: u32) -> Option<NaiveDate> {
        match self {
            Self::Empty => None,
            Self::Small { dates, len, idx: s } => {
                let target = s.checked_add(idx as usize)?;
                (target < *len).then(|| dates[target]).flatten()
            }
            Self::MonthMasks {
                year,
                masks,
                len,
                slot,
            } => {
                for &(month, mut mask) in &masks[*slot..*len] {
                    let ones = mask.count_ones();
                    if idx < ones {
                        for _ in 0..idx {
                            mask &= mask - 1;
                        }
                        return NaiveDate::from_ymd_opt(*year, month, mask.trailing_zeros());
                    }
                    idx -= ones;
                }
                None
            }
            Self::YearMask {
                year,
                words,
                word_idx,
            } => {
                for (offset, &raw_word) in words[*word_idx..].iter().enumerate() {
                    let ones = raw_word.count_ones();
                    if idx < ones {
                        let mut word = raw_word;
                        for _ in 0..idx {
                            word &= word - 1;
                        }
                        let w = u32::try_from(*word_idx + offset).ok()?;
                        return NaiveDate::from_yo_opt(*year, w * 64 + word.trailing_zeros() + 1);
                    }
                    idx -= ones;
                }
                None
            }
            Self::List(iter) => iter.as_slice().get(idx as usize).copied(),
        }
    }
}

impl Iterator for PeriodDates {
    type Item = NaiveDate;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Small { dates, len, idx } => {
                while *idx < *len {
                    let d = dates[*idx];
                    *idx += 1;
                    if let Some(date) = d {
                        return Some(date);
                    }
                }
                None
            }
            Self::MonthMasks {
                year,
                masks,
                len,
                slot,
            } => {
                while *slot < *len {
                    let (month, mask) = &mut masks[*slot];
                    if *mask == 0 {
                        *slot += 1;
                        continue;
                    }
                    let day = mask.trailing_zeros();
                    *mask &= *mask - 1;
                    if let Some(d) = NaiveDate::from_ymd_opt(*year, *month, day) {
                        return Some(d);
                    }
                }
                None
            }
            Self::YearMask {
                year,
                words,
                word_idx,
            } => {
                while *word_idx < words.len() {
                    let word = &mut words[*word_idx];
                    if *word == 0 {
                        *word_idx += 1;
                        continue;
                    }
                    let bit = word.trailing_zeros();
                    *word &= *word - 1;
                    if let Ok(w) = u32::try_from(*word_idx)
                        && let Some(d) = NaiveDate::from_yo_opt(*year, w * 64 + bit + 1)
                    {
                        return Some(d);
                    }
                }
                None
            }
            Self::List(iter) => iter.next(),
        }
    }
}

fn skip_month_masks_before(
    year: i32,
    masks: &mut [(u32, u32); 12],
    len: usize,
    slot: &mut usize,
    min_date: NaiveDate,
) {
    if min_date.year() < year {
        return;
    }
    if min_date.year() > year {
        *slot = len;
        return;
    }
    let min_month = min_date.month();
    let min_day = min_date.day();
    while *slot < len {
        let (month, mask) = &mut masks[*slot];
        if *month < min_month {
            *slot += 1;
            continue;
        }
        if *month == min_month {
            *mask &= !((1u32 << min_day) - 1);
            if *mask == 0 {
                *slot += 1;
            }
        }
        break;
    }
}

fn skip_year_mask_before(
    year: i32,
    words: &mut [u64; 6],
    word_idx: &mut usize,
    min_date: NaiveDate,
) {
    if min_date.year() < year {
        return;
    }
    if min_date.year() > year {
        *word_idx = words.len();
        return;
    }
    let min_doy = min_date.ordinal0();
    let target_word = (min_doy / 64) as usize;
    let target_bit = min_doy % 64;
    if target_word >= words.len() {
        *word_idx = words.len();
        return;
    }
    if target_word > *word_idx {
        *word_idx = target_word;
    }
    if target_word == *word_idx && target_bit > 0 {
        words[*word_idx] &= !((1u64 << target_bit) - 1);
    }
}

fn resolve_set_pos_index(pos: i16, total: u32) -> Option<u32> {
    match pos.cmp(&0) {
        Ordering::Greater => {
            let i = u32::from(pos.unsigned_abs()) - 1;
            (i < total).then_some(i)
        }
        Ordering::Less => {
            let back = u32::from(pos.unsigned_abs());
            (back <= total).then_some(total - back)
        }
        Ordering::Equal => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn year_mask_handles_word_boundaries_skip_before_contains_and_bysetpos() {
        // 2024 is a leap year (366 days, ordinal0 0..=365).
        // Set bits around 64-bit word boundaries: 0 (Jan 1), 63 (Mar 4), 64 (Mar 5),
        // 127 (May 7), 128 (May 8), and 365 (Dec 31).
        let mut words = [0u64; 6];
        for doy in [0u32, 63, 64, 127, 128, 365] {
            words[(doy / 64) as usize] |= 1u64 << (doy % 64);
        }
        let jan_01 = NaiveDate::from_ymd_opt(2024, 1, 1).expect("jan1");
        let day_63 = NaiveDate::from_ymd_opt(2024, 3, 4).expect("day63");
        let day_64 = NaiveDate::from_ymd_opt(2024, 3, 5).expect("day64");
        let day_127 = NaiveDate::from_ymd_opt(2024, 5, 7).expect("day127");
        let day_128 = NaiveDate::from_ymd_opt(2024, 5, 8).expect("day128");
        let dec_31 = NaiveDate::from_ymd_opt(2024, 12, 31).expect("dec31");

        let mut pd = PeriodDates::from_year_mask(2024, words);
        assert!(pd.contains(jan_01));
        assert!(pd.contains(day_63));
        assert!(pd.contains(dec_31));
        assert!(!pd.contains(NaiveDate::from_ymd_opt(2024, 1, 2).expect("jan2")));
        assert!(!pd.contains(NaiveDate::from_ymd_opt(2025, 1, 1).expect("2025")));

        pd.skip_before(day_64);
        assert!(!pd.contains(jan_01));
        assert!(!pd.contains(day_63));
        assert!(pd.contains(day_64));
        let remaining: Vec<NaiveDate> = pd.collect();
        assert_eq!(remaining, vec![day_64, day_127, day_128, dec_31]);

        let pos = PeriodDates::from_year_mask(2024, words).apply_by_set_pos(&[1, 3, -1]);
        assert_eq!(pos.collect::<Vec<_>>(), vec![jan_01, day_64, dec_31]);
    }
}
