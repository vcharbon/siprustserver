//! Whose INVITE offer is still open on a dialog when a peer sends a request on
//! it (RFC 3264 §4, RFC 3311 §5.1–§5.2): the sender's, so an offer it sends now
//! overlaps its own, or this stack's, so relaying one would put a second offer
//! on a dialog. Only a reliable provisional carrying a description answers an
//! INVITE offer before the final (§5.1); an unreliable one answers nothing.
//! An offer a 2xx made to an offerless INVITE is open until the ACK carrying
//! its answer.

use call::{Call, Dialog, DialogId, Ladder, Leg, LegState, OwedAnswer, RequestRecord, Shown};
use sip_message::SipMessage;

/// The owner of the INVITE offer open on the sender's dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenOffer {
    /// The sender's own offer: its INVITE carried one that is unanswered.
    Sender,
    /// An offer of this stack's: shown to the sender in a reliable provisional
    /// and not yet PRACKed, or in a 2xx whose ACK has not brought its answer,
    /// or sent toward a peer that has not answered it.
    Stack,
}

/// The INVITE offer open when `source_leg_id`'s peer sends a request on its
/// dialog `source`, if any: its relayed re-INVITE, the 2xx offer of the peer
/// dialog's last INVITE, the call's initial INVITE (the caller) or the INVITE
/// this stack dialled it with (a callee). An offerless INVITE whose offer this
/// stack showed in a reliable provisional is open until the PRACK; one whose
/// 2xx offer the peer dialog took is open until the ACK answering it leaves
/// there.
pub fn open_offer(
    call: &Call,
    source_leg_id: &str,
    source: Option<&DialogId>,
) -> Option<OpenOffer> {
    let shown = source.map_or("", |id| id.our_tag.as_str());
    let peer = call::helpers::relay_peer_dialog(call, source_leg_id, source);
    if let Some(p) = peer.and_then(|(_, d)| pending_invite(d)) {
        return relayed(call, shown, p);
    }
    if peer.is_some_and(|(_, d)| answer_owed_in_ack(d)) {
        return Some(OpenOffer::Stack);
    }
    if source_leg_id == call.a_leg.leg_id {
        return initial(call, shown, peer);
    }
    let leg = call.b_legs.iter().find(|l| l.leg_id == source_leg_id)?;
    dialled(call, leg, source.map_or("", |id| id.peer_tag.as_str()))
}

/// The re-INVITE relayed onto `dialog` still awaiting its final.
fn pending_invite(dialog: &Dialog) -> Option<&RequestRecord> {
    call::helpers::invite_relay(dialog)
}

/// `dialog` took a 2xx making the offer its INVITE left to it, and the ACK
/// carrying the answer has not left (RFC 3264 §4, [`OwedAnswer::InAck`]): this
/// stack holds that offer unanswered, so no new offer goes onto `dialog`.
fn answer_owed_in_ack(dialog: &Dialog) -> bool {
    matches!(dialog.owed_answer, Some(OwedAnswer::InAck { .. }))
        && call::helpers::sent_exchange(dialog).is_some_and(|x| x.awaited_ack_cseq.is_some())
}

/// A relayed re-INVITE: its offer is the sender's until answered, this stack's
/// once the sender CANCELled it; an offerless one opens this stack's offer.
fn relayed(call: &Call, shown: &str, p: &RequestRecord) -> Option<OpenOffer> {
    let cseq = p.inbound_cseq;
    match (p.offered, p.cancelled) {
        (true, _) if shown_answer(call, shown, cseq) => None,
        (true, false) => Some(OpenOffer::Sender),
        (true, true) => Some(OpenOffer::Stack),
        (false, _) => shown_unpracked_offer(call, shown, cseq).then_some(OpenOffer::Stack),
    }
}

/// The caller's initial INVITE while she has no final. Answered on her face
/// but not by the peer dialog the request would be relayed onto (a reroute's
/// new leg), this stack's offer to that peer is the open one.
fn initial(call: &Call, shown: &str, peer: Option<(&Leg, &Dialog)>) -> Option<OpenOffer> {
    if !matches!(call.a_leg.state(), LegState::Trying | LegState::Early) {
        return None;
    }
    let invite = &call.a_leg_invite;
    let cseq = i64::from(invite.cseq);
    if crate::caller_invite::description(invite).is_none() {
        return shown_unpracked_offer(call, shown, cseq).then_some(OpenOffer::Stack);
    }
    if !shown_answer(call, shown, cseq) {
        return Some(OpenOffer::Sender);
    }
    let (leg, dialog) = peer?;
    let pending = matches!(leg.state(), LegState::Trying | LegState::Early);
    (pending && !responder_answered(call, &leg.leg_id, &dialog.peer_tag, None))
        .then_some(OpenOffer::Stack)
}

/// A callee before its final: the offer this stack dialled it with stays open
/// on its face until a reliable provisional of its own carries the answer.
fn dialled(call: &Call, leg: &Leg, callee_tag: &str) -> Option<OpenOffer> {
    if !matches!(leg.state(), LegState::Trying | LegState::Early) {
        return None;
    }
    let bytes = &leg.dialled_sent()?.image;
    let SipMessage::Request(invite) = sip_message::read_stored(bytes).ok()? else {
        return None;
    };
    invite.sdp()?;
    let cseq = i64::from(invite.cseq().seq());
    (!responder_answered(call, &leg.leg_id, callee_tag, Some(cseq))).then_some(OpenOffer::Stack)
}

/// A reliable provisional shown in the `shown` dialog for the INVITE of CSeq
/// `cseq` carried a description: the answer to that INVITE's offer.
fn shown_answer(call: &Call, shown: &str, cseq: i64) -> bool {
    shown_on(call, shown, cseq).any(|s| s.carried_sdp)
}

/// A reliable provisional shown in the `shown` dialog for the offerless INVITE
/// of CSeq `cseq` carried a description, the offer, and is not yet PRACKed.
fn shown_unpracked_offer(call: &Call, shown: &str, cseq: i64) -> bool {
    shown_on(call, shown, cseq).any(|s| s.carried_sdp && s.ladder != Ladder::Acknowledged)
}

/// The reliable provisionals shown in the `shown` dialog for the INVITE of
/// CSeq `cseq` on that face.
fn shown_on<'a>(call: &'a Call, shown: &'a str, cseq: i64) -> impl Iterator<Item = &'a Shown> {
    call.provisionals
        .iter()
        .filter_map(|p| p.shown.as_ref())
        .filter(move |s| s.tag == shown && s.invite_cseq.as_i64() == cseq)
}

/// The responder on `leg_id`'s dialog `tag` sent a reliable provisional with a
/// description, to the INVITE of CSeq `cseq` where given.
fn responder_answered(call: &Call, leg_id: &str, tag: &str, cseq: Option<i64>) -> bool {
    call.provisionals.iter().any(|p| {
        p.id.leg == leg_id
            && p.id.responder_tag == tag
            && cseq.is_none_or(|want| want == p.id.invite_cseq.as_i64())
            && p.responder_sdp
    })
}
