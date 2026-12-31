//! What an offer a responder made on a dialog this stack dialled is owed
//! (RFC 3264 §4): whether the INVITE this stack sent carried the offer —
//! which tells a reliable provisional's description apart as the OFFER or
//! the answer, and so whether its PRACK owes the answer (RFC 3262 §5) — and
//! the ACK that answers an offer the 2xx left to it.

use call::{Call, Leg, OwedAnswer};
use sip_message::{Method, SipRequest, SipResponse};

use super::ack::{acked_invite_carries_offer, parse_request};
use super::sdp_role::Rides;
use super::sdp_session::{continue_on_leg, Author, Leaving};
use crate::config::SdpFormPolicy;

/// Whether the INVITE of CSeq `invite_cseq` this stack sent on `leg_id` — the
/// leg's initial INVITE or a re-INVITE on one of its dialogs — carried a
/// session description. `true` where no such INVITE is cached: a provisional
/// whose INVITE this stack cannot read is never taken for an offer.
pub(crate) fn invite_carried_offer(call: &Call, leg_id: &str, invite_cseq: i64) -> bool {
    let Some(leg) = call::helpers::find_leg(call, leg_id) else { return true };
    let dialled = leg.dialled_sent().filter(|_| leg.dialled_cseq() == Some(invite_cseq));
    let on_dialog = || {
        let sent = leg.dialogs.iter().filter_map(|d| d.sent_invite.as_ref());
        let named = sent.filter(|r| r.outbound_cseq == invite_cseq);
        named.filter_map(|r| call::helpers::invite_image(leg, r)).next()
    };
    let invite = dialled.or_else(on_dialog).and_then(|sent| parse_request(&sent.image));
    invite.is_none_or(|r| r.sdp().is_some())
}

/// The answer `resp`, a 2xx from `leg_id` carrying no session description to
/// an INVITE that made an offer, leaves out: the one its responder gave that
/// very INVITE in a reliable provisional (RFC 3262 §5), which the party the
/// offer came from was not shown reliably and so does not hold
/// ([`call::helpers::reliable::reliable_answer`]). Her 2xx carries it (RFC
/// 3261 §13.2.1).
pub(crate) fn answer_left_out<'a>(
    call: &'a Call,
    leg_id: &str,
    resp: &SipResponse,
) -> Option<&'a [u8]> {
    let cseq = resp.cseq();
    let accepts = (200..300).contains(&resp.status()) && cseq.method() == Method::Invite;
    if !accepts || resp.sdp().is_some() {
        return None;
    }
    let answer =
        call::helpers::reliable::reliable_answer(call, leg_id, resp.to().tag()?, cseq.seq());
    answer.filter(|_| invite_carried_offer(call, leg_id, i64::from(cseq.seq())))
}

/// Whether a reliable provisional on the responder `tag`'s dialog of `leg_id`
/// carried the offer of the INVITE `invite_cseq` (RFC 3264 §4), shown to the
/// caller or absorbed: that dialog's offer/answer exchange rides the
/// provisional and its PRACK (RFC 3262 §5), so the 2xx's description is no
/// offer.
pub(crate) fn offered_reliably(call: &Call, leg_id: &str, tag: &str, invite_cseq: i64) -> bool {
    let with_sdp = call.provisionals.iter().any(|p| {
        p.id.leg == leg_id
            && p.id.responder_tag == tag
            && p.id.invite_cseq.as_i64() == invite_cseq
            && p.responder_sdp
    });
    with_sdp && !invite_carried_offer(call, leg_id, invite_cseq)
}

/// The offer `resp`, a 2xx to an INVITE this stack sent on `leg_id`, made
/// (RFC 3264 §4): its description, where that INVITE carried none and no
/// reliable provisional of the 2xx's dialog carried one first (RFC 3262 §5).
pub(crate) fn offer_of_2xx(call: &Call, leg_id: &str, resp: &SipResponse) -> Option<Vec<u8>> {
    let description = resp.sdp()?;
    let tag = resp.to().tag().unwrap_or_default();
    let invite_cseq = i64::from(resp.cseq().seq());
    let made = !invite_carried_offer(call, leg_id, invite_cseq)
        && !offered_reliably(call, leg_id, tag, invite_cseq);
    made.then(|| description.to_vec())
}

/// Whether `leg_id`'s confirmed dialog left a provisional's offer to the ACK
/// its 2xx awaits ([`OwedAnswer::DeferredToAck`]).
pub(crate) fn offer_deferred_to_ack(call: &Call, leg_id: &str) -> bool {
    call::helpers::find_leg(call, leg_id).is_some_and(offer_waits_for_ack)
}

fn offer_waits_for_ack(leg: &Leg) -> bool {
    leg.dialogs
        .confirmed()
        .is_some_and(|d| matches!(d.owed_answer, Some(OwedAnswer::DeferredToAck { .. })))
}

/// The answer the caller's `ack` gives, as it leaves on `leg_id`'s confirmed
/// dialog inside the PRACK of the offer deferred to it, its session state
/// continued there, laid on that offer (RFC 3264 §6); `None` when the ACK
/// carries no description or the dialog defers no offer to it
/// ([`offer_deferred_to_ack`]).
pub(crate) fn ack_answer_on_leg(
    call: &mut Call,
    leg_id: &str,
    ack: &SipRequest,
    author: Author<'_>,
    policy: &dyn SdpFormPolicy,
) -> Option<Vec<u8>> {
    let sdp = ack.sdp()?;
    let confirmed = call::helpers::find_leg(call, leg_id).and_then(|l| l.dialogs.confirmed());
    let dialog = confirmed.map(call::Dialog::id);
    let deferred = confirmed.and_then(|d| match &d.owed_answer {
        Some(OwedAnswer::DeferredToAck { offer, .. }) => Some(offer.clone()),
        _ => None,
    })?;
    let rides = Rides::Request { method: &Method::Prack, answers: Some(&deferred), from: None };
    let leaving = Leaving::description(sdp.to_vec());
    Some(continue_on_leg(call, leg_id, dialog.as_ref(), author, rides, leaving, policy).body)
}

/// Whether `leg`'s confirmed dialog holds a 2xx whose ACK this stack composes
/// alone: the §13.2.2.4 obligation is armed and undischarged, and the ACK
/// owes no answer body (RFC 3264 §4): the dialog holds no offer of its 2xx
/// awaiting the answer in that ACK ([`OwedAnswer::InAck`]). That covers an
/// INVITE that carried the offer, a reliable provisional that carried it with
/// a PRACK answering it, sent or still owed (RFC 3262 §5), and a 2xx to an
/// offerless INVITE carrying no description at all.
pub(crate) fn bare_ack_owed(leg: &Leg) -> bool {
    leg.dialogs.confirmed().is_some_and(|d| {
        call::helpers::sent_exchange(d).is_some_and(|x| x.awaited_ack_cseq.is_some())
            && !matches!(d.owed_answer, Some(OwedAnswer::InAck { .. }))
    })
}

/// Note on `leg_id`'s confirmed dialog the offer `resp`, the 2xx it took,
/// made where its INVITE delayed it — the INVITE this stack sent carried
/// none, and no reliable provisional of the dialog carried one first (RFC
/// 3262 §5): the ACK numbered `ack_cseq` answers it ([`OwedAnswer::InAck`],
/// RFC 3264 §4).
pub(crate) fn owe_answer_in_ack(call: &mut Call, leg_id: &str, resp: &SipResponse, ack_cseq: i64) {
    let Some(offer) = resp.sdp() else { return };
    let tag = resp.to().tag().unwrap_or_default();
    let invite_cseq = i64::from(resp.cseq().seq());
    if offered_reliably(call, leg_id, tag, invite_cseq) {
        return;
    }
    let offer = offer.to_vec();
    call::helpers::update_leg(call, leg_id, |leg| {
        let carries = leg.dialogs.confirmed().is_none_or(|d| acked_invite_carries_offer(leg, d));
        if let Some(d) = leg.dialogs.confirmed_mut().filter(|_| !carries) {
            d.owed_answer = Some(OwedAnswer::InAck { ack_cseq, offer });
        }
    });
}

/// Note on `leg_id`'s confirmed dialog that the ACK of `resp`, the first 2xx
/// to the INVITE this stack last sent there on its own account, owes the
/// answer to the offer `resp` made ([`offer_of_2xx`]): the obligation is armed
/// under that INVITE's CSeq, the number the ACK this stack composes carries
/// (RFC 3261 §13.2.2.4), until that ACK leaves with the answer another leg's
/// response brings (`RuleAction::AckLegAnswering`), or answering the offer on
/// this stack's own account with every stream rejected (RFC 3264 §6).
/// Requires `resp` to be a 2xx to that dialog's last sent INVITE, on that
/// dialog: every rule emitting `AckLegAnswering` on the 2xx's own leg selects
/// on both. Nothing where `resp` made no offer, or the dialog's obligation is
/// already armed or discharged.
pub(crate) fn owe_answer_in_own_ack(call: &mut Call, leg_id: &str, resp: &SipResponse) {
    let Some(d) = call::helpers::find_leg(call, leg_id).and_then(|l| l.dialogs.confirmed()) else {
        return;
    };
    if call::helpers::invite_taken(d) {
        return;
    }
    let cseq = i64::from(resp.cseq().seq());
    if offer_of_2xx(call, leg_id, resp).is_none() {
        return;
    }
    call::helpers::set_awaited_ack_cseq(call, leg_id, Some(cseq));
    owe_answer_in_ack(call, leg_id, resp, cseq);
}

/// Note on `leg_id`'s confirmed dialog that `resp`, a 2xx to the INVITE
/// this stack last sent there and no rule took, awaits this stack's ACK,
/// owing the answer to the offer it made where that INVITE delayed it: the
/// BYE that ends the dialog then leaves behind that ACK (RFC 3261
/// §13.2.2.4, §15). Nothing where `resp` answers another INVITE, a 2xx to
/// that INVITE was taken already, or it is a relay whose originator still
/// awaits a final: only a relay left pending draws her one (§15.1.2).
pub fn owe_ack_of_untaken_2xx(call: &mut Call, leg_id: &str, resp: &SipResponse) {
    let cseq = i64::from(resp.cseq().seq());
    let Some(d) = call::helpers::find_leg(call, leg_id).and_then(|l| l.dialogs.confirmed()) else {
        return;
    };
    let last_sent = d.sent_invite.as_ref().map(|r| r.outbound_cseq);
    if last_sent != Some(cseq)
        || call::helpers::invite_taken(d)
        || call::helpers::relayed_invite_pending(d)
    {
        return;
    }
    call::helpers::set_awaited_ack_cseq(call, leg_id, Some(cseq));
    owe_answer_in_ack(call, leg_id, resp, cseq);
}

/// The offer `leg`'s confirmed dialog left to the ACK its 2xx still awaits
/// ([`call::helpers::offer_owed_in_ack`]): the ACK owes its answer (RFC 3264
/// §4).
pub(crate) fn offer_owed_in_ack(leg: &Leg) -> Option<&[u8]> {
    call::helpers::offer_owed_in_ack(leg.dialogs.confirmed()?)
}

/// [`bare_ack_owed`] for `leg_id` of `call`.
pub(crate) fn owes_bare_ack(call: &Call, leg_id: &str) -> bool {
    call::helpers::find_leg(call, leg_id).is_some_and(bare_ack_owed)
}

#[cfg(test)]
#[path = "owed_answer_tests.rs"]
mod tests;
