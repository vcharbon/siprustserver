//! What RFC 3262 still owes a message whose session description passes its
//! bound, no rule having read it ([`crate::dialog_gate::Verdict::EndsCall`]):
//! the PRACK of a reliable provisional (§4), and the 200 of a PRACK that
//! names one shown (§3), answering the offer it makes (§5). The call ends
//! either way.

use b2bua_sdk::event::CallEvent;
use call::helpers::PrackDisposition;
use call::{Call, Provisional};
use sip_message::{BuildHeldSdpOptions, Method, SipRequest};

use crate::config::B2buaConfig;
use crate::effects::{HandlerEffects, HandlerResult};
use crate::owners::Owners;
use crate::rules::actions::{ActionExecutor, Owed, Settle};
use crate::rules::relay;
use crate::turn_scope::TurnScope;

/// `call` once it took the reliable provisional `event` brings on
/// `source_leg_id`, if it is one: its early dialog recorded and its PRACK
/// sent, rejecting the offer it made, where the ending's CANCEL follows it.
/// `call` unchanged for any other event.
pub fn pracked(
    mut call: Call,
    event: &CallEvent,
    source_leg_id: &str,
    config: &B2buaConfig,
    owners: &Owners,
    (turn, now_ms): (&mut TurnScope, i64),
) -> HandlerResult {
    let mut effects = HandlerEffects::new();
    let mut exec = ActionExecutor { config, owners, turn, now_ms };
    let fx = &mut effects;
    if exec.take_reliable_provisional(&mut call, fx, event, source_leg_id).is_some() {
        exec.settle_owed_pracks(&mut call, fx, Owed::Leg(source_leg_id), Settle::Ending);
    }
    HandlerResult { call, effects }
}

/// Whether `req` is a PRACK naming a provisional this stack showed in its
/// dialog and its party has not acknowledged: it draws a 2xx, whatever
/// becomes of the call.
pub fn acknowledges(call: &Call, req: &SipRequest) -> bool {
    if *req.method() != Method::Prack {
        return false;
    }
    let (Some(tag), Some(rack)) = (req.to().tag(), crate::rules::rack_tokens(req)) else {
        return false;
    };
    call::helpers::prack_disposition(call, tag, rack, None) != PrackDisposition::Refuse481
}

/// The answer the 200 of `req`, a PRACK that [`acknowledges`] a provisional,
/// carries (RFC 3262 §5): each stream of the offer `req` makes rejected (RFC
/// 3264 §6), as the next version of the session this stack described in its
/// dialog (§8). `None` where `req` makes no offer: no description, one no
/// reader makes a session of, or the answer to the provisional's own offer.
pub fn answer_in_prack(
    call: &Call,
    req: &SipRequest,
    config: &B2buaConfig,
    now_ms: i64,
) -> Option<Vec<u8>> {
    let tag = req.to().tag()?;
    let named = call::helpers::named_by(call, tag, crate::rules::rack_tokens(req)?)?;
    let offer = req.sdp().filter(|_| !carried_the_offer(call, named))?;
    let leg = call::helpers::leg_shown(call, tag)
        .and_then(|leg_id| call::helpers::find_leg(call, leg_id))
        .unwrap_or(&call.a_leg);
    let options = BuildHeldSdpOptions {
        local_ip: config.home_address(leg.home.as_deref()).0.to_string(),
        now_ms,
    };
    let answer = sip_message::sdp_answer::reject_offer(offer, &options)?;
    let Some(dialog) = leg.dialogs.iter().find(|d| d.our_tag == tag) else { return Some(answer) };
    let origin = relay::next_origin_on(leg, dialog);
    let answer = relay::in_dialog_session(answer, origin.as_deref())?;
    Some(relay::own_on_released_dialog(call, leg, &mut dialog.clone(), answer))
}

/// Whether `named` carried the offer of its responder's dialog, the INVITE
/// having made none: the first description there (RFC 3262 §5).
fn carried_the_offer(call: &Call, named: &Provisional) -> bool {
    let (id, cseq) = (&named.id, named.id.invite_cseq);
    let first = call.provisionals.iter().find(|p| {
        p.responder_sdp
            && p.id.leg == id.leg
            && p.id.responder_tag == id.responder_tag
            && p.id.invite_cseq == cseq
    });
    first.is_some_and(|p| p.id == *id)
        && relay::offered_reliably(call, &id.leg, &id.responder_tag, cseq.as_i64())
}
