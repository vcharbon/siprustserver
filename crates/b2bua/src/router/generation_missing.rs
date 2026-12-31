//! The end of a live call pinned to a config generation this node does not
//! hold (ADR-0076 §6), by the turn that meets it: no rule of the call runs
//! under values it was not created under. The event the turn holds is
//! settled as a discarded turn settles it: a peer's BYE on its confirmed
//! dialog is answered 200 and that dialog ends, any other request but an ACK
//! takes the bare 500, and what the transaction layer made true of a
//! response or of the caller's CANCEL is written on the call
//! ([`super::tripped_event`]), but a 2xx the turn takes itself
//! ([`taking_2xx`]): either way the 2xx to an INVITE this stack sent is ACKed
//! before its dialog's BYE (RFC 3261 §13.2.2.4, §15). The call then ends as a
//! clean teardown ends it: a 503 to a caller still unanswered, a BYE to each
//! confirmed leg, a CANCEL to each ringing one, under the node's own values,
//! the only ones it holds. A call
//! whose caller holds a 2xx ends under the cause
//! [`TerminationCause::Supervisor`], any other under
//! [`TerminationCause::Admission`], her CANCEL in hand included; a CDR event of
//! the call names the missing generation, [`MISSING`]. The call is counted
//! once: its ending turns run as a terminating call's do.

use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use b2bua_sdk::model::{LegEnd, RuleAction};
use call::{Call, CdrEventType, LegState, TerminationCause};
use sip_message::{Method, SipMessage, SipRequest};

use super::off_wire;
use super::RouterCtx;
use crate::effects::HandlerResult;
use crate::store::TurnGuard;

/// The CDR reason of a call ended for its missing generation, and the topic
/// of the ending's turn.
const MISSING: &str = "generation-missing";

/// `call`, being set up, whose caller's INVITE is `caller`, refused the bare
/// 503 before any decision because its generation is missing on this node:
/// the call ends under [`TerminationCause::Admission`], its `Reject` CDR
/// event naming the missing generation.
pub(super) fn refused(
    ctx: &RouterCtx,
    call: Call,
    caller: &SipRequest,
    now_ms: i64,
) -> HandlerResult {
    let mut result = super::initial_turn::refused_unavailable(ctx, call, caller, now_ms);
    let reject =
        result.call.cdr_events.iter_mut().rev().find(|e| e.event_type == CdrEventType::Reject);
    if let Some(event) = reject {
        event.reason = Some(MISSING.into());
    }
    result
}

/// End `call_ref`, resident as `call`, whose pinned generation this node
/// does not hold, on the turn of the event `in_hand` at `now_ms`. The caller
/// holds the per-call lock.
pub(super) async fn end_missing(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    mut call: Call,
    in_hand: off_wire::InHand<'_>,
    now_ms: i64,
) {
    let call_ref = guard.call_ref();
    let off_wire::InHand { event, source_leg_id, direction } = in_hand;
    ctx.metrics.bump_config_generation_missing();
    let taken = taking_2xx(&call, event, source_leg_id);
    if taken.is_empty() {
        super::tripped_event::record(&mut call, event, now_ms);
    }
    let peer_bye = peer_bye_on_confirmed_leg(&call, event, source_leg_id);
    let mut list = Vec::with_capacity(5);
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
    let final_to_caller = call.a_leg.invite_final_sent();
    let established = final_to_caller.is_some_and(|status| (200..300).contains(&status));
    if final_to_caller.is_none() {
        list.push(RuleAction::RespondToALeg {
            status: 503,
            reason: "Service Unavailable".into(),
            header_updates: vec![],
            contacts: vec![],
        });
    }
    let holds_2xx = !taken.is_empty();
    list.extend(taken);
    list.push(RuleAction::BeginTermination {
        reason: Some(MISSING.into()),
        cause: if established { TerminationCause::Supervisor } else { TerminationCause::Admission },
        by_leg: None,
    });
    let actions = off_wire::Actions { topic: MISSING, list, owners: ctx.owners(call_ref) };
    let in_hand = holds_2xx.then_some(off_wire::InHand { event, source_leg_id, direction });
    let ending = off_wire::Ending::Missing { before: &call, actions, in_hand };
    let label = &"the end of a call whose generation this node does not hold";
    off_wire::end(ctx, guard, ending, off_wire::Caller::Answer, now_ms, label).await;
    if peer_bye {
        answer_bye(ctx, call_ref, &call, event).await;
    } else {
        super::tripped::answer_500(ctx, call_ref, Some(&call), event).await;
    }
}

/// The actions that take the 2xx `event` brings to an INVITE this stack sent
/// on `source_leg_id`, a leg of `call`, ahead of the teardown, so its ACK
/// leaves before its dialog's BYE: the 2xx to the INVITE that dialled a leg
/// still ringing confirms its dialog, arming the ACK the BYE follows; the
/// first 2xx to a re-INVITE this stack relayed on a confirmed dialog, under
/// that dialog's tag, is ACKed, answering an offer it makes rejecting every
/// stream (RFC 3264 §6), and the re-INVITE's originator is answered 487 (RFC
/// 3261 §15.1.2). They run after the caller's final, so a confirmation
/// answers her nothing. Empty for any other event, the 2xx to this stack's
/// own re-INVITE included: the recorded event owes its ACK
/// ([`super::tripped_event`]).
fn taking_2xx(call: &Call, event: &CallEvent, source_leg_id: &str) -> Vec<RuleAction> {
    let CallEvent::Sip { message, .. } = event else { return vec![] };
    let SipMessage::Response(resp) = message.as_ref() else { return vec![] };
    if !(200..300).contains(&resp.status()) || resp.cseq().method() != Method::Invite {
        return vec![];
    }
    let Some(leg) = call::helpers::find_leg(call, source_leg_id) else { return vec![] };
    let outbound_cseq = i64::from(resp.cseq().seq());
    let leg_id = source_leg_id.to_string();
    let ringing = matches!(leg.state(), LegState::Trying | LegState::Early);
    if ringing && leg.dialled_cseq() == Some(outbound_cseq) {
        return vec![RuleAction::ConfirmDialog { leg_id }];
    }
    let Some(dialog) = leg.dialogs.confirmed() else { return vec![] };
    let Some(last) = dialog.sent_invite.as_ref().filter(|r| r.outbound_cseq == outbound_cseq)
    else {
        return vec![];
    };
    let on_dialog = resp.to().tag() == Some(dialog.peer_tag.as_str());
    if !on_dialog || !call::helpers::invite_untaken(dialog) || !last.is_relay() {
        return vec![];
    }
    let (status, reason) = (487, "Request Terminated".to_string());
    vec![
        RuleAction::RejectPendingReinvite { leg_id: leg_id.clone(), outbound_cseq, status, reason },
        RuleAction::ResolveCancelledReinvite { leg_id, outbound_cseq },
    ]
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
/// dialog, the answer handed to the rewrite point with `call`'s record.
async fn answer_bye(ctx: &Arc<RouterCtx>, call_ref: &str, call: &Call, event: &CallEvent) {
    let CallEvent::Sip { message, src, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    let Ok(mut resp) = super::responses::build_200(req) else { return };
    ctx.rewrite_answer(call, req, *src, &mut resp);
    super::process::answer_after_the_write(ctx, call_ref, event, Some(Box::new(resp))).await;
}
