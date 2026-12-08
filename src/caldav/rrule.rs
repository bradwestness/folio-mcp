//! Bounded RFC 5545 `RRULE` occurrence generator (`DAILY`, `WEEKLY`, `MONTHLY`, `YEARLY`).

use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc, Weekday};

use crate::caldav::datetime::{EventSpan, IcalDateTime, TimeWindow};
use crate::caldav::rrule_calendar::{
    daily_candidates, monthly_candidates, week_start_for, weekly_candidates, yearly_candidates,
};
pub(crate) use crate::caldav::rrule_parse::{Freq, RRule, parse_rrule};
use crate::caldav::rrule_period::PeriodDates;

const MAX_EXPANSION_WORK_PER_EVENT: usize = 20_000;
/// Shared candidate/period work budget across all recurring `VEVENT`s expanded in a single query.
pub(crate) const MAX_EXPANSION_WORK_TOTAL: usize = 50_000;

/// Expands an `RRULE` starting at `dtstart` into occurrence start times matching `accept` within
/// `search_win`, deducting each evaluated candidate (and each empty period) from `work_budget`.
#[must_use]
pub(crate) fn expand_rrule_starts<F>(
    dtstart: &IcalDateTime,
    search_span: EventSpan,
    rule: &RRule,
    search_win: TimeWindow,
    max_occurrences: usize,
    work_budget: &mut usize,
    mut accept: F,
) -> Vec<IcalDateTime>
where
    F: FnMut(&IcalDateTime) -> bool,
{
    if max_occurrences == 0 || *work_budget == 0 {
        return Vec::new();
    }

    let start_date = dtstart.local_date();
    let search_floor = search_win
        .start
        .checked_sub_signed(search_span.as_exact_duration() + Duration::days(3))
        .map_or(start_date, |dt| dt.date_naive());
    let end_check_floor = search_win
        .end
        .date_naive()
        .checked_sub_signed(Duration::days(2));
    let can_fast_forward = rule.count.is_none();

    let mut out = Vec::new();
    let mut emitted_count = 0usize;
    let mut event_budget = MAX_EXPANSION_WORK_PER_EVENT.min(*work_budget);
    let mut budget = WorkBudget {
        event: &mut event_budget,
        total: work_budget,
    };
    let mut cursor = PeriodCursor::new(
        rule.freq,
        start_date,
        rule.wkst,
        rule.interval,
        search_floor,
        can_fast_forward,
    );
    let initial_cursor = PeriodCursor::new(
        rule.freq,
        start_date,
        rule.wkst,
        rule.interval,
        start_date,
        false,
    );
    let (mut pending_first_period, dtstart_in_first_period) =
        inspect_first_period(cursor, initial_cursor, rule, start_date);

    let eval = PeriodEvalConfig {
        dtstart,
        start_date,
        dtstart_in_first_period,
        rule,
        search_win,
        search_floor,
        end_check_floor,
        max_occurrences,
    };
    if !dtstart_in_first_period
        && eval.emit_unmatched_dtstart(&mut emitted_count, &mut budget, &mut out, &mut accept)
    {
        return out;
    }

    let min_candidate_date = if rule.count.is_none() {
        start_date.max(search_floor)
    } else {
        start_date
    };

    while budget.has_remaining() {
        let mut period_dates = pending_first_period
            .take()
            .unwrap_or_else(|| cursor.candidates(rule, start_date));
        period_dates.skip_before(min_candidate_date);
        let status = eval.process_period(
            period_dates,
            &mut emitted_count,
            &mut budget,
            &mut out,
            &mut accept,
        );
        if status == PeriodStatus::Full {
            return out;
        }
        if status == PeriodStatus::PastLimit
            || cursor
                .earliest_date()
                .is_none_or(|d| is_date_past_window(d, search_win.end))
        {
            break;
        }
        if !cursor.advance(rule.interval) {
            break;
        }
    }

    out
}

/// Checks whether `DTSTART` belongs to the initial recurrence period, reusing that period's
/// candidates when fast-forward did not jump past it.
fn inspect_first_period(
    cursor: PeriodCursor,
    initial_cursor: PeriodCursor,
    rule: &RRule,
    start_date: NaiveDate,
) -> (Option<PeriodDates>, bool) {
    // If fast-forward moved strictly past the first period, `rule.count` is `None` and
    // `start_date < search_floor`, so DTSTART can neither consume COUNT nor intersect `search_win`.
    if cursor != initial_cursor {
        return (None, true);
    }
    let first_period = initial_cursor.candidates(rule, start_date);
    let in_first = first_period.contains(start_date);
    (Some(first_period), in_first)
}

struct WorkBudget<'a> {
    event: &'a mut usize,
    total: &'a mut usize,
}

impl WorkBudget<'_> {
    fn has_remaining(&self) -> bool {
        *self.event > 0 && *self.total > 0
    }

    fn take_one(&mut self) -> bool {
        if !self.has_remaining() {
            return false;
        }
        *self.event -= 1;
        *self.total -= 1;
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeriodStatus {
    Continue,
    PastLimit,
    Full,
}

struct PeriodEvalConfig<'a> {
    dtstart: &'a IcalDateTime,
    start_date: NaiveDate,
    dtstart_in_first_period: bool,
    rule: &'a RRule,
    search_win: TimeWindow,
    search_floor: NaiveDate,
    end_check_floor: Option<NaiveDate>,
    max_occurrences: usize,
}

impl PeriodEvalConfig<'_> {
    /// RFC 5545 §3.8.5.3: `DTSTART` is always the first occurrence in the recurrence set even if
    /// it does not match the `RRULE` filter. Returns `true` if expansion should stop immediately.
    fn emit_unmatched_dtstart<F>(
        &self,
        emitted_count: &mut usize,
        budget: &mut WorkBudget<'_>,
        out: &mut Vec<IcalDateTime>,
        accept: &mut F,
    ) -> bool
    where
        F: FnMut(&IcalDateTime) -> bool,
    {
        if !budget.take_one() {
            return true;
        }
        *emitted_count += 1;
        if self.start_date >= self.search_floor
            && self.dtstart.to_utc_instant() < self.search_win.end
            && accept(self.dtstart)
        {
            out.push(self.dtstart.clone());
            if out.len() >= self.max_occurrences {
                return true;
            }
        }
        self.rule.count.is_some_and(|c| *emitted_count >= c)
    }

    fn process_period<F>(
        &self,
        period_dates: PeriodDates,
        emitted_count: &mut usize,
        budget: &mut WorkBudget<'_>,
        out: &mut Vec<IcalDateTime>,
        accept: &mut F,
    ) -> PeriodStatus
    where
        F: FnMut(&IcalDateTime) -> bool,
    {
        let mut evaluated_any = false;
        for date in period_dates {
            if !budget.take_one() {
                return PeriodStatus::PastLimit;
            }
            evaluated_any = true;
            if date < self.start_date || (!self.dtstart_in_first_period && date == self.start_date)
            {
                continue;
            }
            if !(1..=9999).contains(&date.year()) {
                return PeriodStatus::PastLimit;
            }
            // Pre-window occurrences still consume COUNT slots, but cannot intersect the query
            // window (even after delta shifts) and need not allocate or run `accept`.
            if date < self.search_floor
                && self.rule.until.is_none()
                && self.end_check_floor.is_some_and(|f| date < f)
            {
                if date != self.start_date && !self.dtstart.date_exists_in_tz(date) {
                    continue;
                }
                *emitted_count += 1;
                if self.rule.count.is_some_and(|c| *emitted_count > c) {
                    return PeriodStatus::PastLimit;
                }
                continue;
            }
            let Some(occ) = self.dtstart.with_local_date(date) else {
                return PeriodStatus::PastLimit;
            };
            // RFC 5545 §3.3.10: nonexistent local times generated by RRULE (DST spring-forward
            // gaps) MUST be ignored and MUST NOT count toward COUNT.
            if date != self.start_date && !occ.exists_in_tz() {
                continue;
            }
            if is_past_until(&occ, self.rule.until.as_ref()) {
                return PeriodStatus::PastLimit;
            }
            *emitted_count += 1;
            if self.rule.count.is_some_and(|c| *emitted_count > c) {
                return PeriodStatus::PastLimit;
            }
            if self.end_check_floor.is_none_or(|f| date >= f)
                && occ.to_utc_instant() >= self.search_win.end
            {
                return PeriodStatus::PastLimit;
            }
            if date >= self.search_floor && accept(&occ) {
                out.push(occ);
                if out.len() >= self.max_occurrences {
                    return PeriodStatus::Full;
                }
            }
        }
        if !evaluated_any && !budget.take_one() {
            return PeriodStatus::PastLimit;
        }
        PeriodStatus::Continue
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeriodCursor {
    Daily(NaiveDate),
    Weekly { week_start: NaiveDate },
    Monthly { year: i32, month: u32 },
    Yearly { year: i32 },
}

impl PeriodCursor {
    fn new(
        freq: Freq,
        start_date: NaiveDate,
        wkst: Weekday,
        interval: u32,
        search_floor: NaiveDate,
        fast_forward: bool,
    ) -> Self {
        let step = i64::from(interval);
        match freq {
            Freq::Daily => {
                let mut cur = start_date;
                if fast_forward && search_floor > start_date {
                    let jumps = (search_floor - start_date).num_days() / step;
                    if let Some(jumped) =
                        start_date.checked_add_signed(Duration::days(jumps * step))
                    {
                        cur = jumped;
                    }
                }
                Self::Daily(cur)
            }
            Freq::Weekly => {
                let start_ws = week_start_for(start_date, wkst);
                let mut cur_ws = start_ws;
                if fast_forward && search_floor > start_date {
                    let floor_ws = week_start_for(search_floor, wkst);
                    let jumps = ((floor_ws - start_ws).num_days().max(0) / 7) / step;
                    if let Some(jumped) =
                        start_ws.checked_add_signed(Duration::days(jumps * step * 7))
                    {
                        cur_ws = jumped;
                    }
                }
                Self::Weekly { week_start: cur_ws }
            }
            Freq::Monthly => {
                let mut year = start_date.year();
                let mut month = start_date.month();
                if fast_forward && search_floor > start_date {
                    let start_abs = i64::from(year) * 12 + i64::from(month - 1);
                    let floor_abs =
                        i64::from(search_floor.year()) * 12 + i64::from(search_floor.month() - 1);
                    let jumps = (floor_abs - start_abs).max(0) / step;
                    let target_abs = start_abs + jumps * step;
                    if let (Ok(ty), Ok(tm)) = (
                        i32::try_from(target_abs.div_euclid(12)),
                        u32::try_from(target_abs.rem_euclid(12) + 1),
                    ) {
                        year = ty;
                        month = tm;
                    }
                }
                Self::Monthly { year, month }
            }
            Freq::Yearly => {
                let mut year = start_date.year();
                if fast_forward && search_floor > start_date {
                    let jumps = i64::from(search_floor.year() - year).max(0) / step;
                    if let Ok(ty) = i32::try_from(i64::from(year) + jumps * step) {
                        year = ty;
                    }
                }
                Self::Yearly { year }
            }
        }
    }

    fn earliest_date(self) -> Option<NaiveDate> {
        match self {
            Self::Daily(d) | Self::Weekly { week_start: d } => Some(d),
            Self::Monthly { year, month } => NaiveDate::from_ymd_opt(year, month, 1),
            Self::Yearly { year } => NaiveDate::from_ymd_opt(year, 1, 1),
        }
    }

    fn advance(&mut self, interval: u32) -> bool {
        let step = i64::from(interval);
        match self {
            Self::Daily(d) => {
                let Some(next) = d.checked_add_signed(Duration::days(step)) else {
                    return false;
                };
                if next.year() > 9999 {
                    return false;
                }
                *d = next;
                true
            }
            Self::Weekly { week_start } => {
                let Some(next) = week_start.checked_add_signed(Duration::days(step * 7)) else {
                    return false;
                };
                if next.year() > 9999 {
                    return false;
                }
                *week_start = next;
                true
            }
            Self::Monthly { year, month } => {
                let abs = i64::from(*year) * 12 + i64::from(*month - 1) + step;
                let Ok(ny) = i32::try_from(abs.div_euclid(12)) else {
                    return false;
                };
                let Ok(nm) = u32::try_from(abs.rem_euclid(12) + 1) else {
                    return false;
                };
                if ny > 9999 {
                    return false;
                }
                *year = ny;
                *month = nm;
                true
            }
            Self::Yearly { year } => {
                let Some(ny) = year.checked_add(i32::try_from(interval).unwrap_or(i32::MAX)) else {
                    return false;
                };
                if ny > 9999 {
                    return false;
                }
                *year = ny;
                true
            }
        }
    }

    fn candidates(self, rule: &RRule, start_date: NaiveDate) -> PeriodDates {
        match self {
            Self::Daily(d) => daily_candidates(d, rule),
            Self::Weekly { week_start } => weekly_candidates(week_start, start_date, rule),
            Self::Monthly { year, month } => monthly_candidates(year, month, start_date, rule),
            Self::Yearly { year } => yearly_candidates(year, start_date, rule),
        }
    }
}

fn is_past_until(occ: &IcalDateTime, until: Option<&IcalDateTime>) -> bool {
    let Some(u) = until else {
        return false;
    };
    match u {
        IcalDateTime::Date(u_date) => occ.local_date() > *u_date,
        _ => occ.to_utc_instant() > u.to_utc_instant(),
    }
}

fn is_date_past_window(date: NaiveDate, win_end: DateTime<Utc>) -> bool {
    let cutoff = win_end.date_naive().checked_add_signed(Duration::days(2));
    cutoff.is_some_and(|c| date > c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_budget_charges_per_candidate_and_empty_period() {
        let dtstart = IcalDateTime::parse("00010101T093000Z", &[]).expect("dtstart");
        let win = TimeWindow {
            start: DateTime::parse_from_rfc3339("2026-12-08T00:00:00Z")
                .expect("s")
                .with_timezone(&Utc),
            end: DateTime::parse_from_rfc3339("2026-12-15T00:00:00Z")
                .expect("e")
                .with_timezone(&Utc),
        };
        let rule =
            parse_rrule("FREQ=YEARLY;COUNT=100000;BYDAY=MO,TU,WE,TH,FR,SA,SU").expect("rule");
        let mut budget = 500usize;
        let out = expand_rrule_starts(
            &dtstart,
            EventSpan::Exact(Duration::minutes(30)),
            &rule,
            win,
            10,
            &mut budget,
            |_| false,
        );
        assert_eq!(out.len(), 0);
        // Must consume all 500 candidate units rather than only 2 yearly period units.
        assert_eq!(budget, 0);

        let empty_rule = parse_rrule("FREQ=YEARLY;COUNT=2;BYMONTH=2;BYMONTHDAY=30").expect("empty");
        let mut empty_budget = 25usize;
        let empty_out = expand_rrule_starts(
            &dtstart,
            EventSpan::Exact(Duration::minutes(30)),
            &empty_rule,
            win,
            10,
            &mut empty_budget,
            |_| false,
        );
        assert_eq!(empty_out.len(), 0);
        // 1 unit for unmatched DTSTART + 24 empty yearly periods = 25 units consumed.
        assert_eq!(empty_budget, 0);
    }
}
