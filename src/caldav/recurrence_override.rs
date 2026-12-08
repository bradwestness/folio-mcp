//! Exclusion sets (`EXDATE`, `RECURRENCE-ID`) and `RANGE=THISANDFUTURE` override projection.

use std::collections::HashSet;

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, Utc};

use crate::caldav::datetime::{
    EventSpan, IcalDateTime, MAX_SPAN_DAYS, MAX_SPAN_SECS, RecurrenceKey, TimeWindow,
    compute_event_span, intersects_window,
};
use crate::caldav::recurrence::{ExpandedEvent, RawVevent, maybe_compact_expanded};

/// Tracks excluded dates/instants and an optional `THISANDFUTURE` series cutoff.
#[derive(Default)]
pub(crate) struct Exclusions {
    keys: HashSet<RecurrenceKey>,
    date_only: HashSet<NaiveDate>,
    all_day_dates: HashSet<NaiveDate>,
    floating: HashSet<NaiveDateTime>,
    cutoff: Option<(DateTime<Utc>, NaiveDate)>,
}

impl Exclusions {
    /// Builds exclusions from explicit `EXDATE`s and an optional `THISANDFUTURE` cutoff.
    #[must_use]
    pub(crate) fn from_exdates_and_cutoff(
        exdates: &[IcalDateTime],
        cutoff: Option<&IcalDateTime>,
    ) -> Self {
        let mut ex = Self {
            cutoff: cutoff.map(|c| (c.to_utc_instant(), c.local_date())),
            ..Self::default()
        };
        for dt in exdates {
            ex.insert_dt(dt);
        }
        ex
    }

    /// Builds exclusions from explicit `EXDATE`s only.
    #[must_use]
    pub(crate) fn from_exdates(exdates: &[IcalDateTime]) -> Self {
        Self::from_exdates_and_cutoff(exdates, None)
    }

    /// Builds exclusions from single-instance `RECURRENCE-ID` overrides.
    #[must_use]
    pub(crate) fn from_single_overrides(single_overrides: &[&RawVevent]) -> Self {
        let mut ex = Self::default();
        for ov in single_overrides {
            if let Some(ref rid) = ov.recurrence_id {
                ex.insert_dt(rid);
            }
        }
        ex
    }

    fn insert_dt(&mut self, dt: &IcalDateTime) {
        self.keys.insert(dt.recurrence_key());
        self.all_day_dates.insert(dt.local_date());
        match dt {
            IcalDateTime::Date(d) => {
                self.date_only.insert(*d);
            }
            IcalDateTime::Floating { naive, .. } => {
                self.floating.insert(*naive);
            }
            IcalDateTime::Utc(_) | IcalDateTime::Zoned { .. } => {}
        }
    }

    /// Returns `true` if `occ` falls at or after this exclusion set's `THISANDFUTURE` cutoff.
    #[must_use]
    pub(crate) fn is_past_cutoff(&self, occ: &IcalDateTime) -> bool {
        self.cutoff
            .is_some_and(|(cutoff_instant, cutoff_date)| match occ {
                IcalDateTime::Date(d) => *d >= cutoff_date,
                _ => occ.to_utc_instant() >= cutoff_instant,
            })
    }

    /// Returns `true` if `occ` is suppressed by an `EXDATE`, `RECURRENCE-ID`, or cutoff.
    #[must_use]
    pub(crate) fn is_excluded(&self, occ: &IcalDateTime) -> bool {
        if self.keys.is_empty() && self.cutoff.is_none() {
            return false;
        }
        if !self.keys.is_empty() {
            if self.keys.contains(&occ.recurrence_key())
                || self.date_only.contains(&occ.local_date())
            {
                return true;
            }
            match occ {
                IcalDateTime::Date(d) if self.all_day_dates.contains(d) => return true,
                IcalDateTime::Zoned { naive, .. } if self.floating.contains(naive) => return true,
                IcalDateTime::Floating { naive, .. }
                    if self.floating.contains(naive)
                        || self.keys.contains(&RecurrenceKey::Instant(naive.and_utc())) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        self.is_past_cutoff(occ)
    }
}

/// A `RECURRENCE-ID;RANGE=THISANDFUTURE` delta override (without its own `RRULE`) applied to
/// subsequent occurrences of a parent recurring series per RFC 5545 §3.2.13 / §3.8.4.4.
pub(crate) struct TafDelta<'a> {
    pub override_ev: &'a RawVevent,
    pub rid: &'a IcalDateTime,
    pub rid_instant: DateTime<Utc>,
    pub rid_local_date: NaiveDate,
    pub rid_key: RecurrenceKey,
    pub ov_start: &'a IcalDateTime,
    pub span: EventSpan,
    pub has_explicit_end: bool,
    pub exclusions: Exclusions,
    shift_secs: i64,
}

impl<'a> TafDelta<'a> {
    #[must_use]
    pub(crate) fn new(
        override_ev: &'a RawVevent,
        master_span: EventSpan,
        master_has_explicit_end: bool,
    ) -> Option<Self> {
        let rid = override_ev.recurrence_id.as_ref()?;
        let ov_start = override_ev.dtstart.as_ref().unwrap_or(rid);
        let ov_has_explicit_end = override_ev.dtend.is_some() || override_ev.duration.is_some();
        let span = if ov_has_explicit_end {
            compute_event_span(ov_start, override_ev.dtend.as_ref(), override_ev.duration)
        } else {
            master_span
        };
        let rid_instant = rid.to_utc_instant();
        let rid_local_date = rid.local_date();
        let rid_key = rid.recurrence_key();
        let shift_secs = (ov_start.to_utc_instant() - rid_instant)
            .num_seconds()
            .clamp(-MAX_SPAN_SECS, MAX_SPAN_SECS);
        Some(Self {
            override_ev,
            rid,
            rid_instant,
            rid_local_date,
            rid_key,
            ov_start,
            span,
            has_explicit_end: ov_has_explicit_end || master_has_explicit_end,
            exclusions: Exclusions::from_exdates(&override_ev.exdates),
            shift_secs,
        })
    }

    /// Projects a parent occurrence start time by this `THISANDFUTURE` override's date/time delta.
    #[must_use]
    pub(crate) fn project_start(&self, occ_start: &IcalDateTime) -> Option<IcalDateTime> {
        match self.ov_start {
            IcalDateTime::Date(ov_d) => {
                let day_delta = (*ov_d - self.rid_local_date)
                    .num_days()
                    .clamp(-MAX_SPAN_DAYS, MAX_SPAN_DAYS);
                let new_date = occ_start
                    .local_date()
                    .checked_add_signed(Duration::days(day_delta))?;
                (1..=9999)
                    .contains(&new_date.year())
                    .then_some(IcalDateTime::Date(new_date))
            }
            IcalDateTime::Utc(ov_utc) => {
                let delta = (*ov_utc - self.rid_instant)
                    .num_seconds()
                    .clamp(-MAX_SPAN_SECS, MAX_SPAN_SECS);
                let shifted = occ_start
                    .to_utc_instant()
                    .checked_add_signed(Duration::seconds(delta))?;
                (1..=9999)
                    .contains(&shifted.year())
                    .then_some(IcalDateTime::Utc(shifted))
            }
            IcalDateTime::Zoned { tz, .. } => {
                let rid_date = local_date_in_tz(self.rid, *tz);
                let day_delta = (self.ov_start.local_date() - rid_date)
                    .num_days()
                    .clamp(-MAX_SPAN_DAYS, MAX_SPAN_DAYS);
                let occ_date = local_date_in_tz(occ_start, *tz);
                let new_date = occ_date.checked_add_signed(Duration::days(day_delta))?;
                self.ov_start.with_local_date(new_date)
            }
            IcalDateTime::Floating { .. } => {
                let day_delta = (self.ov_start.local_date() - self.rid_local_date)
                    .num_days()
                    .clamp(-MAX_SPAN_DAYS, MAX_SPAN_DAYS);
                let new_date = occ_start
                    .local_date()
                    .checked_add_signed(Duration::days(day_delta))?;
                self.ov_start.with_local_date(new_date)
            }
        }
    }
}

/// Indexed collection of Form B `THISANDFUTURE` deltas supporting `O(log D)` active lookup.
pub(crate) struct TafDeltaSet<'a> {
    deltas: Vec<TafDelta<'a>>,
    by_date: bool,
    /// `suffix_min_date[i] = min_{j >= i} deltas[j].rid_local_date`, used when `!by_date`.
    suffix_min_date: Vec<NaiveDate>,
    /// `suffix_min_instant[i] = min_{j >= i} deltas[j].rid_instant`, used when `by_date`.
    suffix_min_instant: Vec<DateTime<Utc>>,
}

impl<'a> TafDeltaSet<'a> {
    #[must_use]
    pub(crate) fn new(
        form_b_tafs: &'a [&'a RawVevent],
        all_day_series: bool,
        master_span: EventSpan,
        master_has_explicit_end: bool,
    ) -> Self {
        let mut deltas: Vec<TafDelta<'a>> = form_b_tafs
            .iter()
            .filter_map(|ov| TafDelta::new(ov, master_span, master_has_explicit_end))
            .collect();
        if all_day_series {
            deltas.sort_by_key(|d| (d.rid_local_date, d.rid_instant));
        } else {
            deltas.sort_by_key(|d| d.rid_instant);
        }

        let mut suffix_min_date = Vec::new();
        let mut suffix_min_instant = Vec::new();
        if all_day_series {
            suffix_min_instant.resize(deltas.len(), DateTime::<Utc>::MAX_UTC);
            let mut running = DateTime::<Utc>::MAX_UTC;
            for (i, d) in deltas.iter().enumerate().rev() {
                running = running.min(d.rid_instant);
                suffix_min_instant[i] = running;
            }
        } else {
            suffix_min_date.resize(deltas.len(), NaiveDate::MAX);
            let mut running = NaiveDate::MAX;
            for (i, d) in deltas.iter().enumerate().rev() {
                running = running.min(d.rid_local_date);
                suffix_min_date[i] = running;
            }
        }

        Self {
            deltas,
            by_date: all_day_series,
            suffix_min_date,
            suffix_min_instant,
        }
    }

    #[must_use]
    pub(crate) fn as_slice(&self) -> &[TafDelta<'a>] {
        &self.deltas
    }

    /// Returns the latest delta whose `RECURRENCE-ID` is on or before `occ` in `O(log D)`.
    #[must_use]
    pub(crate) fn active_for(&self, occ: &IcalDateTime) -> Option<&TafDelta<'a>> {
        if self.deltas.is_empty() {
            return None;
        }
        let idx = if let IcalDateTime::Date(d) = occ {
            if self.by_date {
                self.deltas
                    .partition_point(|delta| delta.rid_local_date <= *d)
            } else {
                self.suffix_min_date.partition_point(|&min_d| min_d <= *d)
            }
        } else {
            let occ_instant = occ.to_utc_instant();
            if self.by_date {
                self.suffix_min_instant
                    .partition_point(|&min_inst| min_inst <= occ_instant)
            } else {
                self.deltas
                    .partition_point(|d| d.rid_instant <= occ_instant)
            }
        };
        idx.checked_sub(1).map(|i| &self.deltas[i])
    }
}

/// Widens a query window and span to ensure parent occurrences shifted into `win` by any
/// `TafDelta` are visited during RRULE expansion.
#[must_use]
pub(crate) fn widen_search_for_deltas(
    win: TimeWindow,
    master_span: EventSpan,
    deltas: &[TafDelta<'_>],
) -> (TimeWindow, EventSpan) {
    if deltas.is_empty() {
        return (win, master_span);
    }
    let mut max_span_secs = master_span.as_exact_duration().num_seconds();
    let mut pad_before_secs = 0i64;
    let mut pad_after_secs = 0i64;
    for d in deltas {
        max_span_secs = max_span_secs.max(d.span.as_exact_duration().num_seconds());
        if d.shift_secs > 0 {
            pad_before_secs = pad_before_secs.max(d.shift_secs);
        } else if d.shift_secs < 0 {
            pad_after_secs = pad_after_secs.max(d.shift_secs.saturating_neg());
        }
    }
    let min_rfc_utc = NaiveDate::from_ymd_opt(1, 1, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map_or(win.start, |dt| dt.and_utc());
    let max_rfc_utc = NaiveDate::from_ymd_opt(9999, 12, 31)
        .and_then(|d| d.and_hms_opt(23, 59, 59))
        .map_or(win.end, |dt| dt.and_utc());
    let start = win
        .start
        .checked_sub_signed(Duration::seconds(pad_before_secs.clamp(0, MAX_SPAN_SECS)))
        .map_or(min_rfc_utc, |dt| dt.max(min_rfc_utc))
        .min(win.start);
    let end = win
        .end
        .checked_add_signed(Duration::seconds(pad_after_secs.clamp(0, MAX_SPAN_SECS)))
        .map_or(max_rfc_utc, |dt| dt.min(max_rfc_utc))
        .max(win.end);
    let search_span = EventSpan::Exact(Duration::seconds(max_span_secs.clamp(0, MAX_SPAN_SECS)));
    (TimeWindow { start, end }, search_span)
}

/// Emits a single `RECURRENCE-ID` override if it intersects `win`. Returns `true` if emitted.
pub(crate) fn emit_override_into(
    ov: &RawVevent,
    master_span: Option<EventSpan>,
    win: TimeWindow,
    out: &mut Vec<ExpandedEvent>,
) -> bool {
    let effective_start = ov.dtstart.as_ref().or(ov.recurrence_id.as_ref());
    let Some(start_dt) = effective_start else {
        out.push(ExpandedEvent {
            event: ov.event.clone(),
            sort_instant: None,
        });
        return true;
    };

    let span = if ov.dtend.is_some() || ov.duration.is_some() {
        compute_event_span(start_dt, ov.dtend.as_ref(), ov.duration)
    } else {
        master_span.unwrap_or_else(|| compute_event_span(start_dt, None, None))
    };

    if !intersects_window(start_dt, span, win.start, win.end) {
        return false;
    }

    let mut event = ov.event.clone();
    if event.recurrence_id.is_none()
        && let Some(ref rid) = ov.recurrence_id
    {
        event.recurrence_id = Some(rid.format_display());
    }
    if event.start.is_none() {
        event.start = Some(start_dt.format_display());
        event.all_day = start_dt.is_date();
    }
    if event.end.is_none() && !span.is_zero() {
        event.end = start_dt.apply_span(span).map(|e| e.format_display());
    }

    out.push(ExpandedEvent {
        event,
        sort_instant: Some(start_dt.to_utc_instant()),
    });
    true
}

/// Context for emitting unmatched Form B `THISANDFUTURE` overrides and their `RDATE`s.
pub(crate) struct UnmatchedDeltaCtx<'a> {
    pub master_exclusions: &'a Exclusions,
    pub single_exclusions: &'a Exclusions,
    pub master_span: EventSpan,
    pub win: TimeWindow,
    pub max_items: usize,
}

/// Emits unmatched Form B `THISANDFUTURE` overrides and their in-window `RDATE`s, keeping `out`
/// bounded via compaction and deduplicating `RDATE`s before cloning `CalendarEvent`s.
pub(crate) fn emit_unmatched_deltas(
    deltas: &TafDeltaSet<'_>,
    matched_taf_rids: &HashSet<RecurrenceKey>,
    ctx: &UnmatchedDeltaCtx<'_>,
    out: &mut Vec<ExpandedEvent>,
) {
    if ctx.max_items == 0 {
        return;
    }
    for delta in deltas.as_slice() {
        let mut emitted_unmatched = false;
        if !matched_taf_rids.contains(&delta.rid_key)
            && !ctx.master_exclusions.is_past_cutoff(delta.rid)
            && !delta.exclusions.is_excluded(delta.rid)
            && !delta.exclusions.is_excluded(delta.ov_start)
            && !ctx.single_exclusions.is_excluded(delta.rid)
            && !ctx.single_exclusions.is_excluded(delta.ov_start)
        {
            emitted_unmatched =
                emit_override_into(delta.override_ev, Some(ctx.master_span), ctx.win, out);
            if emitted_unmatched {
                maybe_compact_expanded(out, ctx.max_items);
            }
        }

        if delta.override_ev.rdates.is_empty() {
            continue;
        }
        emit_delta_rdates(delta, emitted_unmatched, ctx, out);
    }
}

fn emit_delta_rdates(
    delta: &TafDelta<'_>,
    emitted_unmatched: bool,
    ctx: &UnmatchedDeltaCtx<'_>,
    out: &mut Vec<ExpandedEvent>,
) {
    let mut in_window: Vec<(&IcalDateTime, DateTime<Utc>)> = delta
        .override_ev
        .rdates
        .iter()
        .filter(|rdate| {
            !ctx.master_exclusions.is_past_cutoff(rdate)
                && !delta.exclusions.is_excluded(rdate)
                && !ctx.single_exclusions.is_excluded(rdate)
                && intersects_window(rdate, delta.span, ctx.win.start, ctx.win.end)
        })
        .map(|rdate| (rdate, rdate.to_utc_instant()))
        .collect();
    in_window.sort_by_key(|&(_, inst)| inst);

    let mut seen_keys = HashSet::new();
    if emitted_unmatched {
        seen_keys.insert(delta.ov_start.recurrence_key());
    }
    let mut emitted = 0usize;
    for (rdate, inst) in in_window {
        if emitted >= ctx.max_items {
            break;
        }
        if !seen_keys.insert(rdate.recurrence_key()) {
            continue;
        }
        let mut ev = delta.override_ev.event.clone();
        let start_str = rdate.format_display();
        ev.all_day = rdate.is_date();
        ev.start = Some(start_str.clone());
        ev.end = if delta.has_explicit_end {
            rdate.apply_span(delta.span).map(|e| e.format_display())
        } else {
            None
        };
        ev.recurrence_id = Some(start_str);
        out.push(ExpandedEvent {
            event: ev,
            sort_instant: Some(inst),
        });
        emitted += 1;
        maybe_compact_expanded(out, ctx.max_items);
    }
}

fn local_date_in_tz(dt: &IcalDateTime, target_tz: chrono_tz::Tz) -> NaiveDate {
    match dt {
        IcalDateTime::Zoned { naive, tz, .. } if *tz == target_tz => naive.date(),
        IcalDateTime::Date(d) => *d,
        IcalDateTime::Floating { naive, .. } => naive.date(),
        _ => dt.to_utc_instant().with_timezone(&target_tz).date_naive(),
    }
}
