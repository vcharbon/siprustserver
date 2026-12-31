//! The refresh of a session this stack runs a timer on (RFC 4028 §7.4,
//! ADR-0094), the one request that leaves for it: an UPDATE without a body, or
//! a re-INVITE offering what the peer holds, by the rule whose id names both
//! ([`call::SESSION_REFRESH_AUTHOR`]). The session timer's lines are written
//! as the turn lands ([`crate::session_timers::send`]).

use call::helpers::{carrying_dialog, find_leg, leg_is_going_away};
use call::{Call, Dialog, RefreshedBy, TimerKey, TimerType};

use crate::effects::HandlerEffects;
use crate::rules::relay;
use crate::session_timers::REFRESH_STEP_MS;

use super::originate::Offered;
use super::reinvite_retry::RETRIES;
use super::ActionExecutor;

/// How a refresh leaves.
enum Refresh {
    Update,
    /// Offering the description the peer holds.
    Reinvite(Vec<u8>),
}

impl ActionExecutor<'_> {
    /// Refresh the session of `leg_id`
    /// ([`b2bua_sdk::model::RuleAction::RefreshSession`]). While the session is
    /// this stack's to refresh, either a refresh leaves, whose outcome arms the
    /// next, or [`TimerType::SessionRefresh`] is armed a step out: never
    /// neither.
    pub(super) fn refresh_session(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
    ) {
        if !is_ours_to_refresh(call, leg_id) {
            return;
        }
        let sent = fx.outbound.len();
        match self.refresh_leaving(call, leg_id) {
            Some(Refresh::Update) => {
                let by = relay::Author::Stack;
                self.send_request_to_leg(call, fx, leg_id, "UPDATE", &[], None, &[], &[], by);
            }
            Some(Refresh::Reinvite(held)) => {
                let (offered, stated) = (Offered::Held, Vec::new());
                self.reinvite_stating(call, fx, leg_id, &held, None, &[], stated, offered, RETRIES);
            }
            None => {}
        }
        if fx.outbound.len() == sent {
            let again = TimerKey::leg(TimerType::SessionRefresh, leg_id);
            self.schedule(call, fx, again, REFRESH_STEP_MS);
        }
    }

    /// The refresh that may leave on `leg_id` now: none while another exchange
    /// is open on its dialog, or where what the peer holds is not on record.
    fn refresh_leaving(&mut self, call: &Call, leg_id: &str) -> Option<Refresh> {
        let leg = find_leg(call, leg_id)?;
        let dialog = carrying_dialog(leg)?;
        if exchange_open(call, leg_id, dialog) {
            return None;
        }
        if leg.session_timer.as_ref().is_some_and(|timer| timer.peer_takes_update) {
            return Some(Refresh::Update);
        }
        relay::held_by_peer(call, leg_id, &dialog.id(), &mut self.turn.notes).map(Refresh::Reinvite)
    }
}

/// Whether the session of `leg_id` runs, is this stack's to refresh, and its
/// leg stands.
fn is_ours_to_refresh(call: &Call, leg_id: &str) -> bool {
    find_leg(call, leg_id).is_some_and(|leg| {
        let running = leg.session_timer.as_ref().and_then(|timer| timer.running);
        running.is_some_and(|running| running.refresher == RefreshedBy::Us)
            && !leg_is_going_away(call.state, leg)
    })
}

/// Whether a refresh on `leg_id`'s `dialog` would meet another exchange there:
/// an INVITE in progress or whose refusal awaits its ACK (RFC 3261 §14.1), or
/// an UPDATE of either side awaiting its final (RFC 3311 §5.2).
fn exchange_open(call: &Call, leg_id: &str, dialog: &Dialog) -> bool {
    let id = dialog.id();
    call::helpers::invite_in_progress(call, leg_id, &id).is_some()
        || call::helpers::refusal_unacknowledged(call, leg_id, &id).is_some()
        || call::helpers::peer_update_pending(call, leg_id, Some(&id))
        || call::helpers::request_offer_unanswered(dialog)
        || dialog.requests.iter().any(|r| r.is_sent() && r.method == "UPDATE")
}
