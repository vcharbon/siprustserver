//! The answer to a party whose relayed request reached nobody
//! ([`RuleAction::RefuseUnreached`](b2bua_sdk::model::RuleAction::RefuseUnreached)),
//! in place of the final its target never gave.

use b2bua_sdk::event::CallEvent;
use b2bua_sdk::model::RuleContext;
use call::helpers::{relayed_invite_with_branch, remove_relay, RecordHolder};
use call::{Call, RequestRecord};
use sip_message::generators;

use crate::effects::HandlerEffects;
use crate::rules::relay;

use super::request_record::send_answer;
use super::snapshot_answer::{snapshot_response_opts, stack_answer};
use super::unrelayed::not_now_retry_after;
use super::ActionExecutor;

/// The relayed request whose transaction the current timeout ended, and where
/// it is kept: a non-INVITE's is settled before the rules, an INVITE's still
/// on its dialog. `None` for a request of this stack's own and any other event.
pub(crate) fn relay_timed_out(ctx: &RuleContext) -> Option<(RecordHolder, RequestRecord)> {
    let CallEvent::Timeout { branch, .. } = ctx.event else { return None };
    match ctx.resolved.record.as_deref() {
        Some((holder, record)) => record.is_relay().then(|| (holder.clone(), record.clone())),
        None => relayed_invite_with_branch(ctx.source_leg()?, branch),
    }
}

impl ActionExecutor<'_> {
    /// [`RuleAction::RefuseUnreached`](b2bua_sdk::model::RuleAction::RefuseUnreached):
    /// the exchange is undone on both faces as a non-2xx final undoes it, and a
    /// refresh that changes nothing is then taken here
    /// (`refresh_taken_here`). A re-INVITE whose originator already holds this
    /// stack's final draws none.
    pub(super) fn refuse_unreached(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        ctx: &RuleContext,
    ) {
        let Some((holder, record)) = relay_timed_out(ctx) else { return };
        let leg_id = ctx.source_leg_id;
        let originator = super::settle::relay_originator(call, leg_id, holder.id());
        let standing = !record.cancelled && !record.cancel_relayed;
        let taken = standing
            .then(|| self.refresh_to_take(call, &originator, (leg_id, &holder), &record))
            .flatten();
        if matches!(record.method.as_str(), "INVITE" | "UPDATE") {
            crate::anchor::offer_refused(call, &originator);
        }
        if record.is_invite() {
            relay::note_offer_settled(call, leg_id, (&holder, &record), None);
            remove_relay(call, leg_id, holder.id(), record.outbound_cseq);
        }
        if record.cancelled {
            return;
        }
        if let Some(taken) = taken {
            return self.take_refresh(call, fx, &originator, &record, taken);
        }
        let answer = if record.cancel_relayed {
            stack_answer(&record, &record.method, 487, "Request Terminated")
        } else {
            let stated = vec![not_now_retry_after()];
            let method = &record.method;
            let opts = snapshot_response_opts(&record, method, Vec::new(), None, stated, None);
            generators::generate_relayed_response(500, "Server Internal Error", &opts)
        };
        send_answer(call, fx, &originator, &record, answer);
    }
}
