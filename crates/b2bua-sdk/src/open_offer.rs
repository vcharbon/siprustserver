//! Whose offer is still open on a dialog when a peer sends a request on it
//! (RFC 3264 §4, RFC 3311 §5.1–§5.2): the sender's, so an offer it sends now
//! overlaps its own, or this stack's, so relaying one would put a second offer
//! on a dialog. Only a reliable provisional carrying a description answers an
//! INVITE offer before the final (§5.1); an unreliable one answers nothing.
//! An offer a 2xx made to an offerless INVITE is open until the ACK carrying
//! its answer: the sender's own where she sent that 2xx, this stack's where it
//! sent it to her or took it on the dialog its relay would ride. An offer this
//! stack sent the sender, in an INVITE, an UPDATE or a PRACK, relayed or its
//! own, is open until her answer; one toward the party her request would be
//! relayed to, its own or relayed for a third party, until that party's.

use call::helpers::RAckTokens;
use call::{CSeq, Call, Dialog, DialogId, Ladder, Leg, LegState, RSeq, RequestRecord, Shown};
use sip_message::header::RAck;
use sip_message::{Method, SipMessage, SipRequest};

/// The owner of the offer open on the sender's dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenOffer {
    /// The sender's own offer: its INVITE carried one that is unanswered, or
    /// its 2xx made one this stack has not ACKed.
    Sender,
    /// An offer of this stack's: shown to the sender in a reliable provisional
    /// and not yet PRACKed, or in a 2xx whose ACK has not brought its answer,
    /// or sent to the sender, or toward a peer, that has not answered it.
    Stack,
    /// No offer is open on the sender's face, but the face its offer would be
    /// relayed onto is not ready for one (RFC 3311 §5.1): the INVITE of the
    /// party there, the caller's initial one or either party's re-INVITE that
    /// made an offer, has no final, and no reliable provisional with a
    /// description shown there for it has been PRACKed.
    PeerUnready,
}

/// The offer open when `source_leg_id`'s peer sends a request on its dialog
/// `source`, if any: the 2xx offers of the last INVITEs on either dialog, an
/// own re-INVITE waiting on either to leave again, its relayed re-INVITE, an
/// offer this stack sent on `source` still unanswered; on the dialog the
/// request would be relayed onto, an offer of this stack's own, sent or waiting
/// to be ([`call::helpers::own_reinvite_parked`]), or one relayed there for
/// another party ([`call::helpers::other_offer_unanswered`]); the call's initial
/// INVITE (the caller) or the INVITE this stack dialled it with (a callee). An
/// offerless INVITE whose offer this stack showed in a reliable provisional is
/// open until the PRACK; one whose offer a 2xx made is open until the ACK
/// answering it. With none open, the request meets [`OpenOffer::PeerUnready`]
/// while the face it would be relayed onto is not ready for an offer.
pub fn open_offer(
    call: &Call,
    source_leg_id: &str,
    source: Option<&DialogId>,
) -> Option<OpenOffer> {
    let shown = source.map_or("", |id| id.our_tag.as_str());
    let own = named_dialog(call, source_leg_id, source);
    if own.and_then(call::helpers::offer_owed_in_ack).is_some() {
        return Some(OpenOffer::Sender);
    }
    let peer = call::helpers::relay_peer_dialog(call, source_leg_id, source);
    if own.is_some_and(retry_waits) || peer.is_some_and(|(_, d)| retry_waits(d)) {
        return Some(OpenOffer::Stack);
    }
    let senders = peer.and_then(|(_, d)| pending_invite(d));
    if let Some(open) = senders.and_then(|p| relayed(call, shown, p)) {
        return Some(open);
    }
    let open_at_sender = own.is_some_and(|d| {
        call::helpers::request_offer_unanswered(d)
            || invite_offer_unanswered(call, source_leg_id, d, |_| true)
    });
    let open_at_peer = peer.is_some_and(|(leg, d)| {
        call::helpers::other_offer_unanswered(call, source_leg_id, source, d)
            || invite_offer_unanswered(call, &leg.leg_id, d, RequestRecord::is_own)
            || call::helpers::own_reinvite_parked(call, &leg.leg_id)
    });
    if open_at_sender || open_at_peer {
        return Some(OpenOffer::Stack);
    }
    if senders.is_some() {
        return None;
    }
    let taken_offer = peer.and_then(|(_, d)| call::helpers::offer_owed_in_ack(d)).is_some();
    if taken_offer || own.is_some_and(|d| answered_with_offer(call, source_leg_id, d, peer)) {
        return Some(OpenOffer::Stack);
    }
    let of_the_setup = if source_leg_id == call.a_leg.leg_id {
        initial(call, shown, peer)
    } else {
        let leg = call.b_legs.iter().find(|l| l.leg_id == source_leg_id)?;
        dialled(call, leg, source.map_or("", |id| id.peer_tag.as_str()))
    };
    of_the_setup.or_else(|| peer_unready(call, own, peer).then_some(OpenOffer::PeerUnready))
}

/// The dialog of `leg_id` that `id` names.
fn named_dialog<'a>(call: &'a Call, leg_id: &str, id: Option<&DialogId>) -> Option<&'a Dialog> {
    let id = id?;
    call::helpers::find_leg(call, leg_id)?.dialogs.by_tags(&id.our_tag, &id.peer_tag)
}

/// Whether this stack's own re-INVITE waits on `dialog` to leave again after
/// a refusal for now ([`call::Dialog::retry_waits`]): its offer is this
/// stack's, open for as long as the wait lasts (ADR-0075 §5).
fn retry_waits(dialog: &Dialog) -> bool {
    dialog.retry_waits.is_some()
}

/// The re-INVITE relayed onto `dialog` still awaiting its final.
fn pending_invite(dialog: &Dialog) -> Option<&RequestRecord> {
    call::helpers::invite_relay(dialog)
}

/// The INVITE this stack last sent on `dialog`, `leg_id`'s, is one `counts`
/// selects and carried an offer the peer has not answered: it awaits its final,
/// and no reliable provisional of the peer's carried the answer (RFC 3262 §5).
fn invite_offer_unanswered(
    call: &Call,
    leg_id: &str,
    dialog: &Dialog,
    counts: fn(&RequestRecord) -> bool,
) -> bool {
    dialog.sent_invite.as_ref().filter(|r| r.offered && counts(r)).is_some_and(|r| {
        call::helpers::invite_awaits_final(dialog)
            && !responder_answered(call, leg_id, &dialog.peer_tag, Some(r.outbound_cseq))
    })
}

/// The 2xx this stack sent on `dialog`, the sender's, awaits her ACK and made
/// an offer (RFC 3264 §4): it carries a description, and neither the INVITE it
/// answers nor a reliable provisional shown in `dialog` for it carried one
/// (RFC 3262 §5).
fn answered_with_offer(
    call: &Call,
    source_leg_id: &str,
    dialog: &Dialog,
    peer: Option<(&Leg, &Dialog)>,
) -> bool {
    let Some(answer) = call::helpers::answered_2xx(dialog) else { return false };
    let Ok(SipMessage::Response(resp)) = sip_message::read_stored(answer.emission.wire().0) else {
        return false;
    };
    resp.sdp().is_some()
        && !invite_offered(call, source_leg_id, answer.cseq, peer)
        && !shown_answer(call, &dialog.our_tag, answer.cseq)
}

/// Whether the INVITE of CSeq `cseq` that `source_leg_id`'s peer sent carried
/// an offer: the call's initial INVITE as the caller sent it, else the
/// re-INVITE as its relay onto the peer dialog records it. `true` for an
/// INVITE neither names.
fn invite_offered(
    call: &Call,
    source_leg_id: &str,
    cseq: i64,
    peer: Option<(&Leg, &Dialog)>,
) -> bool {
    let invite = &call.a_leg_invite;
    if source_leg_id == call.a_leg.leg_id && cseq == i64::from(invite.cseq) {
        return crate::caller_invite::description(invite).is_some();
    }
    let relay = peer.and_then(|(_, d)| d.sent_invite.as_ref());
    relay.filter(|r| r.is_relay() && r.inbound_cseq == cseq).is_none_or(|r| r.offered)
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

/// The face `peer`, the dialog a request received on `own` would be relayed
/// onto, is not ready for an offer (RFC 3311 §5.1): an INVITE its party sent
/// has no final, the re-INVITE relayed onto `own` that made an offer or the
/// caller's initial one, and no reliable provisional carrying a description,
/// the answer to the INVITE's offer or the offer its PRACK answers, was shown
/// there for it and PRACKed. Relayed, the offer would reach that party from a
/// UAS that has not taken that PRACK.
fn peer_unready(call: &Call, own: Option<&Dialog>, peer: Option<(&Leg, &Dialog)>) -> bool {
    let Some((leg, face)) = peer else { return false };
    let reinvite = own
        .and_then(pending_invite)
        .filter(|r| r.offered && r.sent_on(leg, face))
        .map(|r| r.inbound_cseq);
    let setting_up = leg.leg_id == call.a_leg.leg_id
        && matches!(leg.state(), LegState::Trying | LegState::Early);
    let open = reinvite.or_else(|| setting_up.then(|| i64::from(call.a_leg_invite.cseq)));
    open.is_some_and(|cseq| {
        !shown_on(call, &face.our_tag, cseq)
            .any(|s| s.carried_sdp && s.ladder == Ladder::Acknowledged)
    })
}

/// A reliable provisional shown in the `shown` dialog for the INVITE of CSeq
/// `cseq` carried a description: the answer to that INVITE's offer.
fn shown_answer(call: &Call, shown: &str, cseq: i64) -> bool {
    shown_on(call, shown, cseq).any(|s| s.carried_sdp)
}

/// A reliable provisional for the INVITE of CSeq `cseq` that left in the
/// `shown` dialog carried a description: where that INVITE carried an offer,
/// its sender holds the answer (RFC 3262 §5). One numbered but not yet on the
/// wire is not counted.
pub fn answer_shown(call: &Call, shown: &str, cseq: i64) -> bool {
    shown_on(call, shown, cseq).any(Shown::gave_description)
}

/// The PRACK `prack` that `source_leg_id`'s peer sent on its dialog `source`
/// names a reliable provisional shown there that carried an offer of this
/// stack's: a description for an offerless INVITE (RFC 3262 §5). A
/// description such a PRACK carries answers that offer; one any other PRACK
/// carries is an offer of its sender's.
pub fn prack_answers_shown_offer(
    call: &Call,
    source_leg_id: &str,
    source: Option<&DialogId>,
    prack: &SipRequest,
) -> bool {
    let Some(rack) = prack.header::<RAck>().and_then(Result::ok) else { return false };
    let tokens = RAckTokens {
        rseq: RSeq(rack.rseq()),
        cseq: CSeq(rack.seq()),
        names_invite: *rack.method() == Method::Invite,
    };
    let shown = source.map_or("", |id| id.our_tag.as_str());
    let carried = call::helpers::named_by(call, shown, tokens)
        .and_then(|p| p.shown.as_ref())
        .is_some_and(|s| s.carried_sdp);
    let peer = call::helpers::relay_peer_dialog(call, source_leg_id, source);
    carried && !invite_offered(call, source_leg_id, tokens.cseq.as_i64(), peer)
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
pub fn responder_answered(call: &Call, leg_id: &str, tag: &str, cseq: Option<i64>) -> bool {
    call.provisionals.iter().any(|p| {
        p.id.leg == leg_id
            && p.id.responder_tag == tag
            && cseq.is_none_or(|want| want == p.id.invite_cseq.as_i64())
            && p.responder_sdp
    })
}
