//! The ACK a peer's BYE draws before its answer: a rule that answers a peer's
//! BYE by ending its leg ([`LegEnd::PeerByeAnswered`]) first ACKs the 2xx that
//! peer answered this stack's INVITE with and nothing has ACKed yet (RFC 3261
//! §13.2.2.4) — bare where the ACK owes no answer; answering every stream
//! rejected (RFC 3264 §6) where it owes the answer to the 2xx's offer — so the
//! peer's INVITE server transaction completes before its BYE's does. A rule
//! whose actions ACK that leg themselves sends that ACK alone.

use b2bua_sdk::model::{LegEnd, RuleAction, RuleContext};
use call::Call;
use sip_message::Method;

use crate::effects::HandlerEffects;
use crate::rules::relay;

use super::ActionExecutor;

impl ActionExecutor<'_> {
    /// ACK, ahead of `actions`, the 2xx the sender of the turn's BYE answered
    /// and nothing has ACKed, when `actions` end its leg on that BYE and send
    /// it no ACK of their own.
    pub(super) fn ack_before_peer_bye_answer(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        ctx: &RuleContext,
        actions: &[RuleAction],
    ) {
        let source = ctx.source_leg_id;
        if !ctx.request().is_some_and(|r| *r.method() == Method::Bye) {
            return;
        }
        let ends_source = actions.iter().any(|a| {
            matches!(a, RuleAction::TerminateLeg { leg_id, end: LegEnd::PeerByeAnswered }
                if leg_id == source)
        });
        let acks_source = actions
            .iter()
            .any(|a| matches!(a, RuleAction::AckLeg { leg_id, .. } if leg_id == source));
        if !ends_source || acks_source {
            return;
        }
        if relay::owes_bare_ack(call, source) {
            self.ack_own_bare(call, fx, source);
        } else {
            self.ack_rejecting(call, fx, source);
        }
    }
}
