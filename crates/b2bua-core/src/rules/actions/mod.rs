//! `ActionExecutor` — translates a rule's [`RuleAction`]s into a
//! [`HandlerResult`] (updated [`Call`] + typed [`HandlerEffects`]), scoped to
//! the basic-B2BUA action set. State mutations use the `call`-crate lens
//! helpers; outbound messages use the [`crate::rules::relay`] primitives. One
//! module per action family:
//!
//! - `dispatch` — the `RuleAction` → handler table (+ inline state mutations)
//! - `record_write` — the actions that write the record or hand a request to a
//!   service or the limiter, with no SIP leaving
//! - `ack_leg` — the ACK of a 2xx toward a leg, relayed or this stack's own
//! - `evidence` — what evidence the record cannot explain is owed, and the
//!   dialog state it proves (ADR-0055 §4)
//! - `possibly_confirmed` — the caller dialog held while it may carry a 2xx
//!   another owner sent (ADR-0055 §4)
//! - `relay_request` / `relay_response` — relaying the current event to a peer
//! - `relay_pending_response` — a response to a request this stack relayed
//! - `request_record` — the non-INVITE request records: written as a request
//!   leaves or is held, settled by its final, timeout, deadline or a
//!   service's answer (ADR-0055 §2)
//! - `resend_overtaken` — this stack's own request refused 500 behind a later
//!   request of its dialog, sent once more (ADR-0073)
//! - `settle` — the one settle entry: what a leg's end, the call's release
//!   or its termination answers, at its listed triggers (ADR-0055 §2)
//! - `dialog_track` — early-dialog tracking, 2xx confirmation, the a-dialog
//! - `dialog_end` — a leg's dialogs moving to the state its teardown records
//! - `create_leg` — the new leg's INVITE, opening the attempt it dials
//! - `dial_again` — a dialling INVITE refused for its session interval, sent
//!   once more on its leg (ADR-0094)
//! - `originate` — requests the B2BUA sends itself (re-INVITE,
//!   NOTIFY, in-dialog probes)
//! - `session_refresh` — the refresh of a session this stack runs a timer on
//!   (ADR-0094)
//! - `refresh_taken_here` — the 200 to a refresh whose target no connection
//!   reaches, in that target's place (ADR-0094)
//! - `subscription` — this stack as the notifier of a dialog's subscriptions:
//!   a NOTIFY refused once its subscription is terminated, and this stack's
//!   requests queued behind its own unanswered NOTIFY
//! - `prack` — the PRACKs this stack owes responders, settled in one step
//! - `provisional_arrival` — the engine's record of a reliable provisional
//!   as it arrives, before the rules
//! - `show_provisional` — a reliable provisional shown under this stack's number
//! - `respond` — response synthesis toward a leg (finals, provisionals)
//! - `ladder` — the dialog-level retransmission ladders the framework owns
//!   (ADR-0032 X4): arm / repeat / discharge, keyed by obligation
//! - `retire` — leaving a scope: its ladders end and its timers are disarmed
//! - `teardown` — termination policy + the CANCEL builder
//! - `relayed_teardown` — what a minted BYE or CANCEL carries of the peer
//! - `bye` — the BYE this stack sends on a confirmed dialog
//! - `release_held` — what a call still holds to send as it ends at once
//! - `reinvite_cancel` — the transaction-scoped CANCEL of a relayed re-INVITE
//! - `select` — shared leg/dialog selection views
//! - `straggler` — the ACK and BYE a fork straggler's 2xx draws
//! - `target_refresh` — the remote target a re-INVITE or an UPDATE moves,
//!   taken as its answer arrives or leaves

mod ack_leg;
mod authored_final;
mod bye;
mod confirm;
mod create_leg;
mod dial_again;
mod dialog_end;
mod dialog_track;
mod dispatch;
mod evidence;
mod ladder;
mod originate;
mod own_2xx_ack;
mod peer_bye;
pub mod possibly_confirmed;
mod prack;
mod provisional_arrival;
mod record_write;
mod refresh_taken_here;
mod reinvite_cancel;
mod reinvite_retry;
pub(crate) use reinvite_retry::offer_answered;
mod relay_pending_response;
mod relay_request;
mod relay_response;
mod relayed_teardown;
mod release_held;
mod request_record;
mod request_to_leg_method;
mod resend_overtaken;
mod respond;
mod retire;
mod select;
mod session_refresh;
mod settle;
mod show_provisional;
mod snapshot_answer;
mod straggler;
mod subscription;
pub(crate) mod target_refresh;
mod teardown;
mod unreached_relay;
mod unrelayed;

use call::helpers::{disarm_timer, keepalive_fire_at, retire_timers};
use call::{Call, DialogId, TimerEntry, TimerKey, TimerType};

use crate::config::B2buaConfig;
use crate::effects::{CriticalStateEffect, HandlerEffects, HandlerResult};
use crate::turn_scope::TurnScope;

use b2bua_sdk::model::{RuleAction, RuleContext};
use b2bua_sdk::timer_delay::MAX_DELAY_MS;

pub use ladder::ladder_bound;
pub use prack::{Owed, Settle};
pub use provisional_arrival::{invite_open, keep_unshown_answer, Taken};
pub(crate) use request_record::refer_settled;
pub(crate) use settle::{settle, Cause, Legs};
pub(crate) use subscription::holds_requests;
pub(crate) use unreached_relay::relay_timed_out;

/// Executes rule actions against a working copy of the call, drawing every
/// identifier it mints from its turn and noting there what it reports.
pub struct ActionExecutor<'a> {
    pub config: &'a B2buaConfig,
    /// The call's owners, as the shell states them for the turn.
    pub owners: &'a crate::owners::Owners,
    /// The turn the actions run in: its identifier source, its notes and the
    /// wire faults its guarded emissions read.
    pub turn: &'a mut TurnScope,
    pub now_ms: i64,
}

impl<'a> ActionExecutor<'a> {
    /// The marks this stack stamps on what it emits for `call`, under the
    /// turn's owners.
    fn marks<'c>(&self, call: &'c Call) -> crate::rules::relay::CallMarks<'c>
    where
        'a: 'c,
    {
        crate::rules::relay::CallMarks::of(call, self.owners)
    }
}

impl ActionExecutor<'_> {
    /// Apply `actions` to a working copy of the authoritative `call`. The
    /// `ctx` view carries the event; the full struct comes in explicitly —
    /// rules never hold it (ADR-0020 X8). An action that breaks ends the list:
    /// the actions after it are not applied. A peer's BYE the actions answer
    /// by ending its leg first draws the ACK its 2xx is owed (RFC 3261
    /// §13.2.2.4), and a 2xx to this stack's own INVITE is owed its ACK
    /// before any action runs. The actions are charged to the turn's fuel
    /// first: past it the turn is tripped and none is applied (ADR-0057 §3).
    pub fn execute(
        &mut self,
        actions: &[RuleAction],
        call: &Call,
        ctx: &RuleContext,
    ) -> HandlerResult {
        let mut call = call.clone();
        let mut fx = HandlerEffects::new();
        if !self.turn.charge(actions.len(), self.config.caps.actions_per_turn) {
            return HandlerResult { call, effects: fx };
        }
        self.ack_before_peer_bye_answer(&mut call, &mut fx, ctx, actions);
        self.owe_ack_of_own_2xx(&mut call, ctx);
        for action in actions {
            if self.step(action, ctx, &mut call, &mut fx).is_break() {
                break;
            }
        }
        HandlerResult { call, effects: fx }
    }

    /// Arm (or re-arm) the persisted per-call timer `key` `delay_ms` out,
    /// replacing the instance it held under the call's next generation, at
    /// the deadline [`Self::fire_at`] gives it.
    fn schedule(&mut self, call: &mut Call, fx: &mut HandlerEffects, key: TimerKey, delay_ms: i64) {
        let fire_at = self.fire_at(call, &key.timer_type, delay_ms);
        crate::timer_arm::arm(call, fx, key, fire_at);
    }

    /// Snooze the per-call timer `key`: re-arm it `delay_ms` out as
    /// [`Self::schedule`] does, one more snooze counted on the ledger.
    fn snooze(&mut self, call: &mut Call, fx: &mut HandlerEffects, key: TimerKey, delay_ms: i64) {
        let fire_at = self.fire_at(call, &key.timer_type, delay_ms);
        crate::timer_arm::snooze(call, fx, key, fire_at);
    }

    /// The caller's INVITE, rebuilt from `call`'s record for the step that
    /// reads it ([`crate::rules::relay::caller_invite`]).
    fn caller_invite(&mut self, call: &Call) -> Option<sip_message::SipRequest> {
        crate::rules::relay::caller_invite(call, &mut self.turn.notes)
    }

    /// Note that the leg `leg_id` an in-dialog `what` was being built for left
    /// `call` while it was built: the request is not sent.
    fn leg_gone(&mut self, call: &Call, leg_id: &str, what: &str) {
        let detail = format!("{what} on leg {leg_id}: the leg left the record");
        self.turn.notes.defect(crate::turn_notes::REQUEST_KEEPS_ITS_LEG, detail, call);
    }

    /// Whether `what`, an INVITE toward `leg_id`'s dialog `id`, may leave
    /// (RFC 3261 §14.1). With an INVITE transaction in progress on the dialog
    /// it may not: the turn reports the defect
    /// [`ONE_INVITE_PER_DIALOG`](crate::turn_notes::ONE_INVITE_PER_DIALOG),
    /// naming the rule asking and what holds the dialog, and nothing waits to
    /// send it later. ADR-0064.
    fn invite_may_leave(&mut self, call: &Call, leg_id: &str, id: &DialogId, what: &str) -> bool {
        let Some(open) = call::helpers::invite_in_progress(call, leg_id, id) else {
            return true;
        };
        let rule = self.turn.rule.unwrap_or("(none)");
        let (ours, peers) = (&id.our_tag, &id.peer_tag);
        let detail = format!(
            "rule '{rule}': {what} toward leg {leg_id}, dialog {ours}/{peers}, not sent: {open}"
        );
        self.turn.notes.defect(crate::turn_notes::ONE_INVITE_PER_DIALOG, detail, call);
        false
    }

    /// Disarm `key`: off the replicated ledger and the live driver. A key the
    /// ledger does not hold is not in the driver either, so nothing is
    /// cancelled twice.
    fn disarm(&mut self, call: &mut Call, fx: &mut HandlerEffects, key: &TimerKey) {
        if let Some(entry) = disarm_timer(call, key) {
            fx.critical.push(CriticalStateEffect::CancelTimer { key: entry.key });
        }
    }

    /// Remove every ledger entry `spent` selects from the replicated ledger AND
    /// the live driver — one `CancelTimer` per removed key.
    fn scrub_where(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        spent: impl Fn(&TimerEntry) -> bool,
    ) {
        for t in retire_timers(call, spent) {
            fx.critical.push(CriticalStateEffect::CancelTimer { key: t.key });
        }
    }

    /// The deadline of a timer of `timer_type` armed `delay_ms` out. A
    /// `Keepalive` is armed exactly one keepalive interval out whatever it
    /// asks for, so its window resets at most once per interval (ADR-0057
    /// §1); a farther one is a defect at the caller, noted on the turn. Any
    /// other delay, and a `Keepalive`'s with probing off, is held to
    /// [`MAX_DELAY_MS`], a longer one noted on the turn: a policy timer
    /// legitimately outlives a probe cadence, never the maximum. The deadline
    /// saturates at the bounds of `i64`.
    fn fire_at(&mut self, call: &Call, timer_type: &TimerType, delay_ms: i64) -> i64 {
        let interval_ms = self.config.keepalive_interval_sec.saturating_mul(1000);
        if matches!(timer_type, TimerType::Keepalive) && interval_ms > 0 {
            if delay_ms > interval_ms {
                let detail =
                    format!("Keepalive armed {delay_ms} ms out of a {interval_ms} ms cadence");
                self.turn.notes.defect(crate::turn_notes::KEEPALIVE_WITHIN_CADENCE, detail, call);
            }
            let asked = self.now_ms.saturating_add(delay_ms);
            return keepalive_fire_at(asked, self.now_ms, interval_ms);
        }
        if delay_ms > MAX_DELAY_MS {
            let rule = self.turn.rule.unwrap_or("(none)");
            let detail = format!(
                "rule '{rule}': {timer_type:?} armed {delay_ms} ms out, \
                 past the {MAX_DELAY_MS} ms maximum; armed at the maximum"
            );
            self.turn.notes.defect(crate::turn_notes::DELAY_WITHIN_MAXIMUM, detail, call);
        }
        self.now_ms.saturating_add(delay_ms.min(MAX_DELAY_MS))
    }
}
