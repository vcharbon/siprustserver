//! The counts a turn's notes owe the metrics (ADR-0052 §4), the model
//! oracle's violations (ADR-0052 §8), the turns held to a per-call cap
//! (ADR-0057 §7) and the readings of each cap (ADR-0057 §9).

use b2bua_sdk::config::Cap;

use super::catalogue::caps::{MESSAGE_BUDGET_CAP, PEER_KIND};
use super::B2buaMetrics;

/// The `b2bua_cap_trips_total` row of a call the message budget ended.
const MESSAGE_BUDGET_ROW: [&str; 2] = [MESSAGE_BUDGET_CAP, PEER_KIND];

impl B2buaMetrics {
    /// Count one dialog-level ladder that ran to its give-up, for
    /// `b2bua_repeat_give_ups_total{obligation}`.
    pub fn record_repeat_give_up(&self, obligation: &str) {
        self.inner.rows.repeat_give_ups.add(&[obligation], 1);
    }

    /// The give-ups of one obligation kind.
    pub fn repeat_give_ups_total(&self, obligation: &str) -> u64 {
        self.inner.rows.repeat_give_ups.get(&[obligation])
    }

    /// Count one copy of an INVITE final absorbed past its ladder by the
    /// answer of `kind`, for `b2bua_copies_past_schedule_total{kind}`.
    pub fn record_copy_past_schedule(&self, kind: &str) {
        self.inner.rows.copies_past_schedule.add(&[kind], 1);
    }

    /// The copies of one kind absorbed past their ladder.
    pub fn copies_past_schedule_total(&self, kind: &str) -> u64 {
        self.inner.rows.copies_past_schedule.get(&[kind])
    }

    /// Count one model invariant broken or defect met, for
    /// `b2bua_model_defects_total{invariant}`.
    pub fn record_model_defect(&self, invariant: &str) {
        self.inner.rows.model_defects.add(&[invariant], 1);
    }

    /// The violations of one model invariant or defect.
    pub fn model_defects_total(&self, invariant: &str) -> u64 {
        self.inner.rows.model_defects.get(&[invariant])
    }

    /// Count one turn that crossed `cap`, for `b2bua_cap_trips_total{cap,kind}`.
    pub fn record_cap_trip(&self, cap: Cap) {
        self.inner.rows.cap_trips.add(&[cap.label(), cap.kind().label()], 1);
    }

    /// The turns that crossed `cap`.
    pub fn cap_trips_of(&self, cap: Cap) -> u64 {
        self.inner.rows.cap_trips.get(&[cap.label(), cap.kind().label()])
    }

    /// Count one call ended by a Call-ID's message budget (ADR-0063 §6), for
    /// `b2bua_cap_trips_total{cap="messages_per_call_id",kind="peer"}`.
    pub fn record_message_budget_trip(&self) {
        self.inner.rows.cap_trips.add(&MESSAGE_BUDGET_ROW, 1);
    }

    /// The calls ended by a Call-ID's message budget.
    pub fn message_budget_trips(&self) -> u64 {
        self.inner.rows.cap_trips.get(&MESSAGE_BUDGET_ROW)
    }

    /// Count one turn that grew the collection `cap` bounds across its half,
    /// for `b2bua_cap_near_total{cap}`.
    pub fn record_cap_near(&self, cap: Cap) {
        self.inner.rows.cap_near.add(&[cap.label()], 1);
    }

    /// The turns that grew the collection `cap` bounds across its half.
    pub fn cap_near_of(&self, cap: Cap) -> u64 {
        self.inner.rows.cap_near.get(&[cap.label()])
    }

    /// Raise `cap`'s reading to `value` (`b2bua_cap_peak{cap}`) and, for a
    /// cap on what grows with a call's age, its reading per started hour to
    /// `per_hour` (`b2bua_cap_peak_per_hour{cap}`); a `0` reads nothing.
    pub fn record_cap_reading(&self, cap: Cap, value: u64, per_hour: u64) {
        if value > 0 {
            self.inner.rows.cap_peak.raise_at(cap.index(), value);
        }
        if let (true, Some(at)) = (per_hour > 0, cap.aged_index()) {
            self.inner.rows.cap_peak_per_hour.raise_at(at, per_hour);
        }
    }

    /// The largest reading of `cap` a landed turn left.
    pub fn cap_peak_of(&self, cap: Cap) -> u64 {
        self.inner.rows.cap_peak.get(&[cap.label()])
    }

    /// The largest reading of the aged `cap` per started hour of a grant.
    pub fn cap_peak_per_hour_of(&self, cap: Cap) -> u64 {
        self.inner.rows.cap_peak_per_hour.get(&[cap.label()])
    }

    /// Write the turn counts' families, in exposition order.
    pub(super) fn render_turn_counts(&self, s: &mut String) {
        let rows = &self.inner.rows;
        rows.repeat_give_ups.render(s);
        rows.copies_past_schedule.render(s);
        rows.model_defects.render(s);
        rows.cap_trips.render(s);
        rows.cap_near.render(s);
        rows.cap_peak.render(s);
        rows.cap_peak_per_hour.render(s);
        self.inner.record_sizes.render(s);
        self.inner.call_windows.render(s);
    }
}
