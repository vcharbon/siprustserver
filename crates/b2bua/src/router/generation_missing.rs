//! The end of a live call pinned to a config generation this node does not
//! hold (ADR-0073 §6), by the turn that meets it: no rule of the call runs
//! under values it was not created under. The event the turn holds is
//! settled as a discarded turn settles it: a peer's BYE on its confirmed
//! dialog is answered 200 and that dialog ends, any other request but an ACK
//! takes the bare 500, and what the transaction layer made true of a
//! response or of the caller's CANCEL is written on the call
//! ([`super::tripped_event`]). The call then ends as a clean teardown ends
//! it: a 503 to a caller still unanswered, a BYE to each confirmed leg, a
//! CANCEL to each ringing one, under the cause
//! [`TerminationCause::GenerationMissing`] and the node's own values, the only
//! ones it holds. The call is counted once: its ending turns run as a
//! terminating call's do.

use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use b2bua_sdk::model::{LegEnd, RuleAction};
use call::{Call, CdrEventType, LegState, TerminationCause};
use sip_message::{Method, SipMessage};

use super::off_wire;
use super::RouterCtx;

/// The CDR reason, and the topic of the ending's turn.
const MISSING: &str = "generation-missing";

/// End `call_ref`, resident as `call`, whose pinned generation this node
/// does not hold, on the turn of `event`, which arrived on `source_leg_id`
/// at `now_ms`. The caller holds the per-call lock.
pub(super) async fn end_missing(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    mut call: Call,
    event: &CallEvent,
    source_leg_id: &str,
    now_ms: i64,
) {
    ctx.metrics.bump_config_generation_missing();
    super::tripped_event::record(&mut call, event, now_ms);
    let peer_bye = peer_bye_on_confirmed_leg(&call, event, source_leg_id);
    let mut list = Vec::with_capacity(4);
    if peer_bye {
        let end = LegEnd::PeerByeAnswered;
        list.push(RuleAction::TerminateLeg { leg_id: source_leg_id.to_string(), end });
    }
    list.push(RuleAction::AddCdrEvent {
        event_type: CdrEventType::Bye,
        leg_id: call.a_leg.leg_id.clone(),
        status_code: None,
        reason: Some(MISSING.into()),
    });
    if call.a_leg.invite_final_sent().is_none() {
        list.push(RuleAction::RespondToALeg {
            status: 503,
            reason: "Service Unavailable".into(),
            header_updates: vec![],
            contacts: vec![],
        });
    }
    list.push(RuleAction::BeginTermination {
        reason: Some(MISSING.into()),
        cause: TerminationCause::GenerationMissing,
        by_leg: None,
    });
    let actions = off_wire::Actions { topic: MISSING, list, owners: ctx.owners(call_ref) };
    let ending = off_wire::Ending::Actions { before: &call, actions };
    let label = &"the end of a call whose generation this node does not hold";
    off_wire::end(ctx, call_ref, ending, off_wire::Caller::Answer, now_ms, label).await;
    if peer_bye {
        answer_bye(ctx, call_ref, event).await;
    } else {
        super::tripped::answer_500(ctx, call_ref, event).await;
    }
}

/// Whether `event` is a BYE from the peer of `source_leg_id`, a leg `call`
/// holds confirmed.
fn peer_bye_on_confirmed_leg(call: &Call, event: &CallEvent, source_leg_id: &str) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Request(req) = message.as_ref() else { return false };
    *req.method() == Method::Bye
        && call::helpers::find_leg(call, source_leg_id)
            .is_some_and(|leg| leg.state() == LegState::Confirmed)
}

/// Answer the BYE `event` carries `200 OK`, behind the write that ended its
/// dialog.
async fn answer_bye(ctx: &Arc<RouterCtx>, call_ref: &str, event: &CallEvent) {
    let CallEvent::Sip { message, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    let Ok(resp) = super::responses::build_200(req) else { return };
    super::process::answer_after_the_write(ctx, call_ref, event, Some(Box::new(resp))).await;
}
