//! Recurrence set assembly: `RRULE` + `RDATE` - `EXDATE` + `RECURRENCE-ID` overrides.

use std::collections::{BTreeMap, HashSet};

use chrono::{DateTime, Utc};

use crate::caldav::datetime::{
    EventSpan, IcalDateTime, RecurrenceKey, TimeWindow, compute_event_span, intersects_window,
};
use crate::caldav::recurrence_override::{
    Exclusions, TafDeltaSet, UnmatchedDeltaCtx, emit_override_into, emit_unmatched_deltas,
    widen_search_for_deltas,
};
use crate::caldav::rrule::{expand_rrule_starts, parse_rrule};
use crate::model::CalendarEvent;

/// Parsed raw `VEVENT` with recurrence metadata needed for window expansion.
#[derive(Debug, Clone)]
pub(crate) struct RawVevent {
    pub event: CalendarEvent,
    pub dtstart: Option<IcalDateTime>,
    pub dtend: Option<IcalDateTime>,
    pub duration: Option<EventSpan>,
    pub exdates: Vec<IcalDateTime>,
    pub rdates: Vec<IcalDateTime>,
    pub recurrence_id: Option<IcalDateTime>,
    pub recurrence_id_this_and_future: bool,
}

/// An expanded or standalone `CalendarEvent` paired with its UTC sort key.
#[derive(Debug, Clone)]
pub(crate) struct ExpandedEvent {
    pub event: CalendarEvent,
    pub sort_instant: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct UidGroup {
    master: Option<RawVevent>,
    extra_masters: Vec<RawVevent>,
    overrides: Vec<RawVevent>,
}

struct SegmentSpec<'a> {
    source: &'a RawVevent,
    fallback_span: Option<(EventSpan, bool)>,
    form_b_tafs: &'a [&'a RawVevent],
    single_exclusions: &'a Exclusions,
    cutoff: Option<&'a IcalDateTime>,
}

/// Sorts expanded events chronologically (dated events before dateless ones).
pub(crate) fn sort_expanded_events(events: &mut [ExpandedEvent]) {
    events.sort_by(|a, b| {
        a.sort_instant
            .is_none()
            .cmp(&b.sort_instant.is_none())
            .then_with(|| a.sort_instant.cmp(&b.sort_instant))
            .then_with(|| a.event.start.cmp(&b.event.start))
            .then_with(|| a.event.uid.cmp(&b.event.uid))
            .then_with(|| a.event.recurrence_id.cmp(&b.event.recurrence_id))
    });
}

/// Compacts `events` to the chronologically earliest `max_items` entries.
pub(crate) fn compact_expanded(events: &mut Vec<ExpandedEvent>, max_items: usize) {
    sort_expanded_events(events);
    events.truncate(max_items);
}

/// Compacts `events` whenever its length exceeds `2 * max_items`, keeping staging RAM `O(max_items)`.
pub(crate) fn maybe_compact_expanded(events: &mut Vec<ExpandedEvent>, max_items: usize) {
    if events.len() > max_items.saturating_mul(2) {
        compact_expanded(events, max_items);
    }
}

/// Expands parsed `RawVevent`s from a single iCalendar resource within `win`.
#[must_use]
pub(crate) fn expand_raw_vevents(
    raw_events: Vec<RawVevent>,
    win: TimeWindow,
    max_items: usize,
    work_budget: &mut usize,
) -> Vec<ExpandedEvent> {
    if max_items == 0 {
        return Vec::new();
    }

    let mut groups: BTreeMap<String, UidGroup> = BTreeMap::new();
    let mut standalone: Vec<RawVevent> = Vec::new();

    for raw in raw_events {
        if raw.event.uid.is_empty() {
            standalone.push(raw);
            continue;
        }
        let group = groups.entry(raw.event.uid.clone()).or_default();
        if raw.recurrence_id.is_some() {
            group.overrides.push(raw);
        } else if group.master.is_none() {
            group.master = Some(raw);
        } else {
            group.extra_masters.push(raw);
        }
    }

    let mut out = Vec::new();
    let empty_exclusions = Exclusions::default();

    for raw in &standalone {
        let seg = SegmentSpec {
            source: raw,
            fallback_span: None,
            form_b_tafs: &[],
            single_exclusions: &empty_exclusions,
            cutoff: None,
        };
        expand_series_segment(&seg, win, max_items, work_budget, &mut out);
        maybe_compact_expanded(&mut out, max_items);
    }

    for group in groups.values() {
        expand_uid_group(
            group,
            &empty_exclusions,
            win,
            max_items,
            work_budget,
            &mut out,
        );
        maybe_compact_expanded(&mut out, max_items);
    }

    compact_expanded(&mut out, max_items);
    out
}

fn expand_uid_group(
    group: &UidGroup,
    empty_exclusions: &Exclusions,
    win: TimeWindow,
    max_items: usize,
    work_budget: &mut usize,
    out: &mut Vec<ExpandedEvent>,
) {
    let master_span_info = group.master.as_ref().and_then(|m| {
        m.dtstart.as_ref().map(|s| {
            let span = compute_event_span(s, m.dtend.as_ref(), m.duration);
            let explicit = m.dtend.is_some() || m.duration.is_some();
            (span, explicit)
        })
    });
    let master_span = master_span_info.map(|(s, _)| s);

    let mut single_overrides: Vec<&RawVevent> = Vec::new();
    let mut taf_overrides: Vec<&RawVevent> = Vec::new();
    for ov in &group.overrides {
        if ov.recurrence_id_this_and_future && ov.recurrence_id.is_some() {
            taf_overrides.push(ov);
        } else {
            single_overrides.push(ov);
        }
    }
    let master_is_all_day = group
        .master
        .as_ref()
        .and_then(|m| m.dtstart.as_ref())
        .is_some_and(IcalDateTime::is_date);
    if master_is_all_day {
        taf_overrides.sort_by_cached_key(|ov| {
            ov.recurrence_id
                .as_ref()
                .map(|r| (r.local_date(), r.to_utc_instant()))
        });
    } else {
        taf_overrides
            .sort_by_cached_key(|ov| ov.recurrence_id.as_ref().map(IcalDateTime::to_utc_instant));
    }

    // Build single-override exclusions once per UID group to avoid O(|form_a| * |single_overrides|).
    let single_exclusions = Exclusions::from_single_overrides(&single_overrides);

    // Indices of THISANDFUTURE overrides that define their own RRULE (Form A series restarts).
    let form_a_indices: Vec<usize> = taf_overrides
        .iter()
        .enumerate()
        .filter_map(|(i, ov)| ov.event.recurrence_rule.is_some().then_some(i))
        .collect();

    let first_form_a = form_a_indices
        .first()
        .copied()
        .unwrap_or(taf_overrides.len());
    let master_deltas = &taf_overrides[..first_form_a];
    let master_cutoff = form_a_indices
        .first()
        .and_then(|&i| taf_overrides[i].recurrence_id.as_ref());

    if let Some(ref master) = group.master {
        let seg = SegmentSpec {
            source: master,
            fallback_span: None,
            form_b_tafs: master_deltas,
            single_exclusions: &single_exclusions,
            cutoff: master_cutoff,
        };
        expand_series_segment(&seg, win, max_items, work_budget, out);
        maybe_compact_expanded(out, max_items);
    } else {
        // Orphan THISANDFUTURE overrides without RRULE or master: emit each in-window override.
        for ov in master_deltas {
            if emit_override_into(ov, master_span, win, out) {
                maybe_compact_expanded(out, max_items);
            }
        }
    }

    for (pos, &idx) in form_a_indices.iter().enumerate() {
        let next_idx = form_a_indices
            .get(pos + 1)
            .copied()
            .unwrap_or(taf_overrides.len());
        let attached_deltas = &taf_overrides[idx + 1..next_idx];
        let next_cutoff = form_a_indices
            .get(pos + 1)
            .and_then(|&j| taf_overrides[j].recurrence_id.as_ref());
        let seg = SegmentSpec {
            source: taf_overrides[idx],
            fallback_span: master_span_info,
            form_b_tafs: attached_deltas,
            single_exclusions: &single_exclusions,
            cutoff: next_cutoff,
        };
        expand_series_segment(&seg, win, max_items, work_budget, out);
        maybe_compact_expanded(out, max_items);
    }

    for extra in &group.extra_masters {
        let seg = SegmentSpec {
            source: extra,
            fallback_span: None,
            form_b_tafs: &[],
            single_exclusions: empty_exclusions,
            cutoff: None,
        };
        expand_series_segment(&seg, win, max_items, work_budget, out);
        maybe_compact_expanded(out, max_items);
    }

    for ov in single_overrides {
        if emit_override_into(ov, master_span, win, out) {
            maybe_compact_expanded(out, max_items);
        }
    }
}

fn expand_series_segment(
    seg: &SegmentSpec<'_>,
    win: TimeWindow,
    max_items: usize,
    work_budget: &mut usize,
    out: &mut Vec<ExpandedEvent>,
) {
    let master = seg.source;
    let effective_start = master.dtstart.as_ref().or(master.recurrence_id.as_ref());
    let Some(dtstart) = effective_start else {
        out.push(ExpandedEvent {
            event: master.event.clone(),
            sort_instant: None,
        });
        maybe_compact_expanded(out, max_items);
        return;
    };

    let (span, has_explicit_end) = resolve_segment_span(master, dtstart, seg.fallback_span);

    let master_exclusions = Exclusions::from_exdates_and_cutoff(&master.exdates, seg.cutoff);
    let deltas = TafDeltaSet::new(seg.form_b_tafs, dtstart.is_date(), span, has_explicit_end);

    let is_recurring = master.event.recurrence_rule.is_some() || !master.rdates.is_empty();
    let mut candidate_starts = Vec::new();
    let mut unsupported_master_emitted = false;

    let accepts = |occ: &IcalDateTime| -> bool {
        candidate_matches_window(
            occ,
            span,
            &master_exclusions,
            seg.single_exclusions,
            &deltas,
            win,
        )
    };

    if let Some(ref raw_rule) = master.event.recurrence_rule {
        if let Some(rule) = parse_rrule(raw_rule) {
            let (search_win, search_span) = widen_search_for_deltas(win, span, deltas.as_slice());
            candidate_starts.extend(expand_rrule_starts(
                dtstart,
                search_span,
                &rule,
                search_win,
                max_items,
                work_budget,
                accepts,
            ));
        } else {
            // Malformed or unsupported RRULE: fail closed to the unexpanded master event without
            // requiring DTSTART to intersect the window, suppressing via EXDATE, or fabricating
            // a RECURRENCE-ID.
            if dtstart.to_utc_instant() < win.end && !master_exclusions.is_past_cutoff(dtstart) {
                out.push(ExpandedEvent {
                    event: master.event.clone(),
                    sort_instant: Some(dtstart.to_utc_instant()),
                });
                maybe_compact_expanded(out, max_items);
                unsupported_master_emitted = true;
            }
        }
    } else if accepts(dtstart) {
        candidate_starts.push(dtstart.clone());
    }

    let dtstart_key = dtstart.recurrence_key();
    for rdate in &master.rdates {
        if unsupported_master_emitted && rdate.recurrence_key() == dtstart_key {
            continue;
        }
        if accepts(rdate) {
            candidate_starts.push(rdate.clone());
        }
    }

    candidate_starts.sort_by_cached_key(IcalDateTime::to_utc_instant);

    let mut seen_keys = HashSet::new();
    let mut matched_taf_rids = HashSet::new();
    let mut emitted = 0usize;

    for occ_start in candidate_starts {
        if emitted >= max_items {
            break;
        }
        if !seen_keys.insert(occ_start.recurrence_key()) {
            continue;
        }
        let Some(expanded) = materialize_occurrence(
            master,
            &occ_start,
            span,
            has_explicit_end,
            is_recurring,
            &deltas,
            &mut matched_taf_rids,
        ) else {
            continue;
        };
        out.push(expanded);
        emitted += 1;
        maybe_compact_expanded(out, max_items);
    }

    let unmatched_ctx = UnmatchedDeltaCtx {
        master_exclusions: &master_exclusions,
        single_exclusions: seg.single_exclusions,
        master_span: span,
        win,
        max_items,
    };
    emit_unmatched_deltas(&deltas, &matched_taf_rids, &unmatched_ctx, out);
}

fn resolve_segment_span(
    master: &RawVevent,
    dtstart: &IcalDateTime,
    fallback: Option<(EventSpan, bool)>,
) -> (EventSpan, bool) {
    if master.dtend.is_some() || master.duration.is_some() {
        (
            compute_event_span(dtstart, master.dtend.as_ref(), master.duration),
            true,
        )
    } else if let Some(fb) = fallback {
        fb
    } else {
        (compute_event_span(dtstart, None, None), false)
    }
}

fn candidate_matches_window(
    occ: &IcalDateTime,
    span: EventSpan,
    master_exclusions: &Exclusions,
    single_exclusions: &Exclusions,
    deltas: &TafDeltaSet<'_>,
    win: TimeWindow,
) -> bool {
    if master_exclusions.is_excluded(occ) || single_exclusions.is_excluded(occ) {
        return false;
    }
    if let Some(delta) = deltas.active_for(occ) {
        let Some(projected) = delta.project_start(occ) else {
            return false;
        };
        return !delta.exclusions.is_excluded(occ)
            && !delta.exclusions.is_excluded(&projected)
            && !single_exclusions.is_excluded(&projected)
            && intersects_window(&projected, delta.span, win.start, win.end);
    }
    intersects_window(occ, span, win.start, win.end)
}

fn materialize_occurrence(
    master: &RawVevent,
    occ_start: &IcalDateTime,
    master_span: EventSpan,
    master_has_explicit_end: bool,
    is_recurring: bool,
    deltas: &TafDeltaSet<'_>,
    matched_taf_rids: &mut HashSet<RecurrenceKey>,
) -> Option<ExpandedEvent> {
    if let Some(delta) = deltas.active_for(occ_start) {
        if matches_rid(occ_start, delta.rid, delta.rid_key) {
            matched_taf_rids.insert(delta.rid_key);
        }
        let projected = delta.project_start(occ_start)?;
        let mut ev = delta.override_ev.event.clone();
        ev.all_day = projected.is_date();
        ev.start = Some(projected.format_display());
        ev.end = if delta.has_explicit_end {
            projected.apply_span(delta.span).map(|e| e.format_display())
        } else {
            None
        };
        ev.recurrence_id = Some(occ_start.format_display());
        return Some(ExpandedEvent {
            event: ev,
            sort_instant: Some(projected.to_utc_instant()),
        });
    }

    let mut ev = master.event.clone();
    let start_str = occ_start.format_display();
    ev.all_day = occ_start.is_date();
    ev.start = Some(start_str.clone());
    ev.end = if master_has_explicit_end {
        occ_start
            .apply_span(master_span)
            .map(|e| e.format_display())
    } else {
        None
    };
    if is_recurring {
        ev.recurrence_id = Some(start_str);
    }
    Some(ExpandedEvent {
        event: ev,
        sort_instant: Some(occ_start.to_utc_instant()),
    })
}

fn matches_rid(occ: &IcalDateTime, rid: &IcalDateTime, rid_key: RecurrenceKey) -> bool {
    if occ.recurrence_key() == rid_key {
        return true;
    }
    match (occ, rid) {
        (IcalDateTime::Date(d), _) => *d == rid.local_date(),
        (_, IcalDateTime::Date(d)) => occ.local_date() == *d,
        (IcalDateTime::Zoned { naive: a, .. }, IcalDateTime::Floating { naive: b, .. })
        | (IcalDateTime::Floating { naive: a, .. }, IcalDateTime::Zoned { naive: b, .. }) => a == b,
        _ => false,
    }
}
