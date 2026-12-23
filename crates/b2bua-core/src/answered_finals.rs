//! The finals a turn sends to received non-INVITE requests and re-INVITEs,
//! kept on the record while a copy of the request may still come (RFC 3261
//! §17.2.1, §17.2.2): a node serving the call from the record answers a copy
//! as the final it holds has it, which the record may hold before the wire
//! saw it. The caller's initial INVITE keeps its final on its leg. CANCEL and
//! ACK are never answered here: the transaction layer answers a CANCEL
//! itself, and an ACK draws no response.

use call::{AnsweredRequest, Call, CallModelState, Repeated, RetainedEmission};
use sip_message::{Method, SipResponse};

use crate::effects::{HandlerResult, OutboundBody, OutboundSipEffect, OutboundTxnMode};

/// `result` with the request each final it sends answers kept on its record,
/// those kept 64·T1 at `now_ms` dropped. A final on the same transaction as
/// one kept replaces it. A turn that ends the call keeps none.
pub fn retain(mut result: HandlerResult, now_ms: i64) -> HandlerResult {
    let call = &mut result.call;
    call.answered.retain(|a| a.completed_at(now_ms));
    if call.state == CallModelState::Terminated {
        call.answered.clear();
        return result;
    }
    for eff in &result.effects.outbound {
        let Some(answered) = answered_by(call, eff, now_ms) else { continue };
        call.answered.retain(|a| {
            !(sip_message::header::same_branch(&a.branch, &answered.branch)
                && a.method == answered.method)
        });
        call.answered.push(answered);
    }
    result
}

/// The request `eff` answers with its final at `now_ms`, `None` when `eff` is
/// no final this module keeps. An accepted re-INVITE keeps no final.
fn answered_by(call: &Call, eff: &OutboundSipEffect, now_ms: i64) -> Option<AnsweredRequest> {
    let (OutboundTxnMode::ServerResponse, OutboundBody::Response(resp)) = (&eff.mode, &eff.body)
    else {
        return None;
    };
    let method = resp.cseq().method();
    if resp.status() < 200
        || matches!(method, Method::Cancel | Method::Ack)
        || answers_initial_invite(call, eff, resp)
    {
        return None;
    }
    let branch = resp.top_via().branch().filter(|b| !b.is_empty())?;
    let accepts_invite = *method == Method::Invite && resp.status() < 300;
    let response = (!accepts_invite).then(|| {
        RetainedEmission::on_trigger(
            resp.image().to_vec(),
            eff.destination.clone(),
            Repeated::response(method.as_str(), resp.status()),
        )
    });
    Some(AnsweredRequest::new(method.as_str(), branch, response, now_ms))
}

/// Whether `eff` sends `resp` to the caller's initial INVITE.
fn answers_initial_invite(call: &Call, eff: &OutboundSipEffect, resp: &SipResponse) -> bool {
    *resp.cseq().method() == Method::Invite
        && resp.cseq().seq() == call.a_leg_invite.cseq
        && eff.leg_id.as_deref() == Some(call.a_leg.leg_id.as_str())
}

#[cfg(test)]
mod tests;
