//! What a response to the INVITE that dialled a leg tells the anchor's early
//! dialogs as it arrives, before any rule reads it ([`early`]): whether or
//! not a rule relays it, the callee side's party spoke in that dialog. So
//! does the `P-Early-Media` of the callee's UPDATE and of its 2xx to a PRACK
//! or an UPDATE inside an early dialog (RFC 5009 §8).

use b2bua_sdk::caller_invite;
use call::{Call, LegState};
use sip_message::early_media::early_media_of_request;
use sip_message::sdp_doc::SdpDirection;
use sip_message::{
    anchored_media_line, anchored_stream, early_media, read_stored, Method, SipMessage, SipRequest,
    SipResponse,
};

use super::early::{self, EarlyKey, Provisional};
use super::{anchor_of, set_anchor, AnchorSideId, CallAnchor, Direction, Statement};
use crate::effects::{
    BufferedObservabilityEffect, HandlerEffects, OutboundBody, OutboundSipEffect,
};
use crate::rules::relay::Part;

/// `call`'s anchor once `resp`, from `leg_id`, answered the INVITE that
/// dialled that leg: a 101–198 is a provisional of the early dialog its To
/// tag names (its description and its `P-Early-Media`), a 199 ends that
/// dialog (RFC 6228), a 2xx answers and closes the table, a final of 300 or
/// more ends every early dialog of the leg. An early dialog dropped for room
/// is noted in `effects` ([`BufferedObservabilityEffect::EarlyDialogUntracked`]),
/// and so is a 2xx that closed the callee side
/// ([`BufferedObservabilityEffect::EarlyAnswerClosed`]).
/// A call carrying no grant, a table the answer closed, a leg that ended or
/// that the callee side's keys were not offered on, and any other response
/// are left as they are.
pub fn callee_responded(
    call: &mut Call,
    effects: &mut HandlerEffects,
    leg_id: &str,
    resp: &SipResponse,
) {
    let Some(mut anchor) = anchor_of(call) else { return };
    if anchor.answered || !answers_dialling_invite(call, leg_id, resp) {
        return;
    }
    if !speaks_for_the_callee(call, &anchor, leg_id) {
        return;
    }
    let dialog = EarlyKey::new(leg_id, resp.to().tag().unwrap_or_default());
    let stated = resp.sdp().and_then(|sdp| stated_by(call, &anchor, &dialog, sdp));
    match resp.status() {
        199 => early::ended(&mut anchor, &dialog),
        101..=198 => {
            let line = media_line(call, resp.sdp());
            let early_media = early_media(resp, line).map(Direction::from);
            let heard =
                early::provisional(&mut anchor, &dialog, Provisional { stated, early_media });
            if heard.dropped {
                effects.buffered.push(BufferedObservabilityEffect::EarlyDialogUntracked);
            }
        }
        200..=299 => {
            if early::answered(&mut anchor, &dialog, stated) {
                effects.buffered.push(BufferedObservabilityEffect::EarlyAnswerClosed);
            }
        }
        300.. => early::leg_failed(&mut anchor, leg_id),
        _ => return,
    }
    set_anchor(call, &anchor);
}

/// Whether the party of `leg_id` may be the one `anchor`'s callee side faces:
/// its leg has not ended, and was dialled under the keys the side has.
fn speaks_for_the_callee(call: &Call, anchor: &CallAnchor, leg_id: &str) -> bool {
    let ended = |leg: &call::Leg| leg.leg_id == leg_id && leg.state() == LegState::Terminated;
    let secured = anchor.callee.secured.as_ref();
    !call.b_legs.iter().any(ended)
        && secured.is_none_or(|side| side.offered_on.iter().any(|leg| leg == leg_id))
}

/// What `sdp`, a description of `dialog` in a response to the INVITE that
/// dialled its leg, states: the answer to that INVITE's offer, or an offer
/// where it made none. On a secured side, nothing where no line of it is
/// taken.
fn stated_by(call: &Call, anchor: &CallAnchor, dialog: &EarlyKey, sdp: &[u8]) -> Option<Statement> {
    let stated = Statement::from(anchored_stream(sdp)?);
    if anchor.callee.secured.is_none() {
        return Some(stated);
    }
    let part = if dialled_an_offer(call, &dialog.leg) { Part::Dialling } else { Part::Offer };
    let key = anchor.line_taken(AnchorSideId::Callee, Some(dialog), part, sdp)?;
    Some(Statement { key: Some(key), ..stated })
}

/// Whether the INVITE that dialled `leg_id` made an offer; the caller's own,
/// where the record keeps no image of the one dialled.
pub(super) fn dialled_an_offer(call: &Call, leg_id: &str) -> bool {
    let leg = call.b_legs.iter().find(|leg| leg.leg_id == leg_id);
    let sent = leg.and_then(|leg| read_stored(&leg.dialled_sent()?.image).ok());
    match sent {
        Some(SipMessage::Request(invite)) => invite.sdp().is_some(),
        _ => caller_invite::description(&call.a_leg_invite).is_some(),
    }
}

/// `call`'s anchor once `resp`, from `leg_id`, a 2xx to a PRACK or an UPDATE
/// in an early dialog the table tracks, states `P-Early-Media` (RFC 5009
/// §8): that dialog's early media is what it states. Any other response is
/// left as it is.
pub fn callee_responded_inside(call: &mut Call, leg_id: &str, resp: &SipResponse) {
    let inside = matches!(resp.cseq().method(), Method::Prack | Method::Update);
    if !inside || !(200..300).contains(&resp.status()) {
        return;
    }
    let tag = resp.to().tag().unwrap_or_default();
    let line = media_line(call, resp.sdp());
    stated_inside(call, &EarlyKey::new(leg_id, tag), early_media(resp, line));
}

/// `call`'s anchor once a rule relayed `req`, an UPDATE from `leg_id`'s
/// party in an early dialog the table tracks, stating `P-Early-Media` (RFC
/// 5009 §8): that dialog's early media is what it states. `outbound`, the
/// messages the rule sends, holds the UPDATE relayed: an UPDATE the stack
/// refuses or holds states nothing. Any other request is left as it is.
pub fn callee_requested(
    call: &mut Call,
    leg_id: &str,
    req: &SipRequest,
    outbound: &[OutboundSipEffect],
) {
    let relayed = outbound.iter().any(|out| {
        out.from_leg.as_deref() == Some(leg_id)
            && matches!(&out.body, OutboundBody::Request(sent) if sent.method() == Method::Update)
    });
    if req.method() != Method::Update || !relayed {
        return;
    }
    let tag = req.from().tag().unwrap_or_default();
    let line = media_line(call, req.sdp());
    stated_inside(call, &EarlyKey::new(leg_id, tag), early_media_of_request(req, line));
}

/// `call`'s anchor once `dialog`, an early dialog of a leg the stack dials
/// that the table tracks, stated `stated` as its early media.
fn stated_inside(call: &mut Call, dialog: &EarlyKey, stated: Option<SdpDirection>) {
    let Some(stated) = stated else { return };
    let Some(mut anchor) = anchor_of(call) else { return };
    if anchor.answered || !anchor.early.iter().any(|d| d.dialog == *dialog) {
        return;
    }
    let heard = Provisional { stated: None, early_media: Some(Direction::from(stated)) };
    early::provisional(&mut anchor, dialog, heard);
    set_anchor(call, &anchor);
}

/// The place of the anchored stream among the media lines (RFC 3264 §6:
/// an answer's lines are its offer's): by `sdp` where the message carries
/// one, else by the caller's offer, else the first.
fn media_line(call: &Call, sdp: Option<&[u8]>) -> usize {
    let offered = || caller_invite::description(&call.a_leg_invite).and_then(anchored_media_line);
    sdp.and_then(anchored_media_line).or_else(offered).unwrap_or(0)
}

/// Whether `resp`, from `leg_id`, answers the INVITE that dialled that leg,
/// a leg the stack dials.
pub(super) fn answers_dialling_invite(call: &Call, leg_id: &str, resp: &SipResponse) -> bool {
    let Some(leg) = call.b_legs.iter().find(|l| l.leg_id == leg_id) else { return false };
    resp.cseq().method() == Method::Invite
        && leg.dialled_cseq() == Some(i64::from(resp.cseq().seq()))
}

#[cfg(test)]
mod tests;
