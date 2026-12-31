//! What a call still holds to send as it ends at once
//! ([`b2bua_sdk::model::RuleAction::TerminateCall`]): the BYE waiting behind
//! the ACK of this stack's 2xx, the requests queued behind its own NOTIFY
//! ([`super::subscription`]) and the BYE of a caller dialog possibly confirmed
//! ([`super::possibly_confirmed`]). Nothing waits once the call is over, so
//! each leaves now: a party left without its BYE stays in a dialog nobody ends.
//!
//! A CANCEL waits outside the call: its transaction holds it until the
//! INVITE's first provisional, past the call's end (RFC 3261 §9.1, ADR-0034).

use call::{Call, DialogId, TimerType};

use crate::effects::HandlerEffects;

use super::ActionExecutor;

impl ActionExecutor<'_> {
    /// Send every request `call` holds, each dialog's in the order asked for,
    /// and end its holds.
    pub(super) fn release_held(&mut self, call: &mut Call, fx: &mut HandlerEffects) {
        for (leg_id, id) in queues(call) {
            let mut queued = Vec::new();
            call::helpers::update_dialog(call, &leg_id, &id, |d| {
                queued = std::mem::take(&mut d.queued);
            });
            for q in queued {
                self.send_queued(call, fx, &leg_id, &id, q.request);
            }
        }
        for tag in possibly_confirmed(call) {
            self.release_possibly_confirmed(call, fx, &tag);
        }
    }
}

/// The dialogs of `call` holding requests, each under its leg.
fn queues(call: &Call) -> Vec<(String, DialogId)> {
    let legs = std::iter::once(&call.a_leg).chain(call.b_legs.iter());
    legs.flat_map(|leg| leg.dialogs.iter().map(move |d| (leg, d)))
        .filter(|(_, d)| !d.queued.is_empty())
        .map(|(leg, d)| (leg.leg_id.clone(), d.id()))
        .collect()
}

/// The tags of the caller dialogs `call` holds possibly confirmed.
fn possibly_confirmed(call: &Call) -> Vec<String> {
    let held = call.timers.iter().filter_map(|t| match t.timer_type() {
        TimerType::PossiblyConfirmed { tag } => Some(tag.clone()),
        _ => None,
    });
    held.collect()
}
