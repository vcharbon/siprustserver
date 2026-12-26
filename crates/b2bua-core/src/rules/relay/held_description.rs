//! The session a dialog's peer holds (RFC 3264 §8): the far side of the last
//! offer/answer exchange completed on the dialog, as the peer received it.
//! Each description that leaves on the dialog is recorded ([`note_sent`]): an
//! answer completes its exchange, an offer only once the peer answers it, in
//! a 2xx relayed back or in a PRACK or ACK it sends ([`note_offer_answered`]);
//! a refused, unanswered or open offer moves nothing, and the streams of one
//! refused or timed out leave the dialog's state ([`note_offer_settled`]).
//!
//! A later response to an INVITE whose offer a reliable provisional already
//! answered on the dialog, or the final to an offerless INVITE whose offer a
//! reliable provisional carried (RFC 3262 §5), states a description the peer
//! ignores (RFC 3261 §13.2.1) ([`later_response`]). From the author of the
//! session the peer holds, it carries that session byte for byte where
//! nothing left after it; where an offer did, it carries no description (RFC
//! 6337 §3.1.1), as the held bytes would state a version below one already
//! sent there. From another author (a destination rerouted to behind that
//! provisional) it answers the INVITE's offer as a first response does; to an
//! offerless INVITE it carries no description, PRACKed or not, a second offer
//! being barred there (RFC 3261 §13.2.1).

use call::helpers::RecordHolder;
use call::{Call, DialogId, DialogSdpSession, RequestRecord, SentDescription, StreamLayout};
use sip_message::{parse_origin, parse_origin_value, Method};

use super::sdp_dialogs::{dialog_session, dialog_session_mut};
use super::sdp_role::offers_in;
use super::sdp_session::{note_absorbed_offer, Author};

/// What a later response to an INVITE whose offer the peer already holds the
/// answer to carries toward that peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LaterResponse {
    /// The description the peer holds, byte for byte
    /// ([`Answers::Given`](super::sdp_role::Answers::Given)).
    Repeats,
    /// No description: an offer left toward the peer after the one it holds.
    Withholds,
}

/// What a later response by `author`, stating `sdp`, carries toward `leg_id`'s
/// peer on its dialog `dialog`, where a reliable provisional there already
/// carried a description for the INVITE the response is to, `offerless` or
/// not: `None` where the peer holds no session there, or, for an INVITE that
/// carried the offer, where the session it holds is not `author`'s. For an
/// offerless INVITE a response by another author than that of the session the
/// peer holds withholds, as does one by another author than that of the offer
/// shown there while the peer holds none: no offer is left for it to make
/// (RFC 3261 §13.2.1). `sdp`, where it states a version of the last description sent
/// there above that one's, is a version `author`'s peer spent that the peer
/// never receives ([`note_absorbed_offer`]).
pub(super) fn later_response(
    call: &mut Call,
    leg_id: &str,
    dialog: Option<&DialogId>,
    author: Author<'_>,
    sdp: Option<&[u8]>,
    offerless: bool,
) -> Option<LaterResponse> {
    let state = dialog_session(call, leg_id, dialog)?;
    let by_author = |d: &SentDescription| d.author.as_deref() == author.leg();
    let sent = state.sent_description.as_deref();
    let later = match state.held_description.as_deref() {
        Some(held) if by_author(held) && sent == Some(held) => LaterResponse::Repeats,
        Some(held) if by_author(held) => LaterResponse::Withholds,
        Some(_) if offerless => LaterResponse::Withholds,
        None if offerless && sent.is_some_and(|shown| !by_author(shown)) => {
            LaterResponse::Withholds
        }
        _ => return None,
    };
    let spent = match (sdp.and_then(parse_origin), state.sent_origin.as_deref()) {
        (Some(now), Some(sent)) => parse_origin_value(sent).is_some_and(|was| {
            now.identifies_same_session(&was) && now.session_version > was.session_version
        }),
        _ => false,
    };
    if let (true, Author::Leg(from), Some(sdp)) = (spent, author, sdp) {
        note_absorbed_offer(call, from, sdp);
    }
    Some(later)
}

/// Record `bytes`, written by `author`, as the last description sent on the
/// dialog whose session state is `state`: the description the peer holds too
/// where it `completes` an exchange, an answer to the peer's offer;
/// `displaced` the streams the dialog carried before it, where it is an offer
/// inside the dialog ([`SentDescription::displaced`]).
pub(super) fn note_sent(
    state: &mut DialogSdpSession,
    bytes: &[u8],
    author: Author<'_>,
    completes: bool,
    displaced: Option<Box<StreamLayout>>,
) {
    let sent = Box::new(SentDescription {
        bytes: bytes.to_vec(),
        author: author.leg().map(str::to_string),
        displaced,
    });
    if completes {
        state.held_description = Some(sent.clone());
    }
    state.sent_description = Some(sent);
}

/// Record that `leg_id`'s peer answered, on its dialog `dialog` (`None`: the
/// leg's one dialog), the offer this stack last sent there (RFC 3264 §4): the
/// peer now holds that offer.
pub(super) fn note_offer_answered(call: &mut Call, leg_id: &str, dialog: Option<&DialogId>) {
    if let Some(state) = dialog_session_mut(call, leg_id, dialog) {
        state.take_displaced();
        state.held_description.clone_from(&state.sent_description);
    }
}

/// Record what became of the request `record` of this stack's, relayed or its
/// own, on the dialog of `leg_id` that `holder` names, by the `status` its
/// peer answered it, `None` where its transaction timed out. A session
/// description it offered (RFC 3264 §4) and the peer refused, or never
/// answered, moves nothing (§8, RFC 3261 §14.1, RFC 3311 §5.2): the dialog
/// carries again the streams it carried before
/// ([`DialogSdpSession::offer_refused`]), which a 2xx leaves nothing of.
/// Nothing on a provisional, where the request offered none, where a reliable
/// provisional of the peer's had answered the INVITE's offer (RFC 3262 §5),
/// the exchange then complete, or on a retired dialog.
pub(crate) fn note_offer_settled(
    call: &mut Call,
    leg_id: &str,
    (holder, record): (&RecordHolder, &RequestRecord),
    status: Option<u16>,
) {
    let RecordHolder::Dialog(dialog) = holder else { return };
    let method = Method::from_wire(&record.method);
    let provisional = status.is_some_and(|status| status < 200);
    let answered = method == Method::Invite
        && b2bua_sdk::open_offer::responder_answered(
            call,
            leg_id,
            &dialog.peer_tag,
            Some(record.outbound_cseq),
        );
    if provisional || !record.offered || !offers_in(&method) || answered {
        return;
    }
    let Some(state) = dialog_session_mut(call, leg_id, Some(dialog)) else { return };
    match status {
        Some(200..=299) => drop(state.take_displaced()),
        _ => state.offer_refused(),
    }
}

#[cfg(test)]
#[path = "held_description_tests.rs"]
mod tests;
