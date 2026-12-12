//! Where a description stands in the offer/answer exchange of its dialog, as
//! the seam works it out from the message it rides ([`Rides`]): outside any
//! exchange, opening the dialog's session, inside the dialog, or answering a
//! request of the dialog's peer ([`Carried`]); and which offer of that peer
//! it answers ([`Answers`]). One method table ([`exchange`]) states what each
//! method's messages are to the exchange.
//!
//! A later response to an INVITE whose offer a reliable provisional already
//! answered on the dialog (RFC 3262 §5) states a description the peer ignores
//! (RFC 3261 §13.2.1): [`later`] tells what it carries
//! ([`LaterResponse`]), from the response's own INVITE and the dialog it is
//! shown in. Once the description has left, [`note_answered`] records what
//! the message told of the peer's offers.

use call::{Call, DialogId, PeerDescribed, RequestRecord};
use sip_message::{Method, SipRequest};

use super::dialog::shown_tag_of;
use super::held_description::{later_response, note_offer_answered, LaterResponse};
use super::sdp_session::{note_absorbed_offer, Author};

/// The message a description rides, as its sender holds it: what the seam
/// works out the description's role from.
#[derive(Clone, Copy)]
pub enum Rides<'a> {
    /// A response of `status` to the caller's initial INVITE, `invite`.
    CallerInviteResponse { invite: &'a SipRequest, status: u16 },
    /// A response of `status` relayed back for the request `record` this
    /// stack relayed, of the record's method; `answered_on` the dialog of the
    /// leg the request was relayed on, where the response came from.
    RelayedResponse { record: &'a RequestRecord, status: u16, answered_on: &'a DialogId },
    /// A response of `status` this stack gives to `request`.
    OwnResponse { request: &'a SipRequest, status: u16 },
    /// A `method` request inside a dialog, relayed or this stack's own;
    /// `answers` the peer's offer its description answers, as the peer sent
    /// it (a PRACK's answer to the reliable provisional's offer).
    Request { method: &'a Method, answers: Option<&'a [u8]> },
    /// An ACK; `owed` the offer of the 2xx it acknowledges, where the dialog
    /// holds one awaiting its answer.
    Ack { owed: Option<&'a [u8]> },
}

/// Where a description stands in the offer/answer exchange of its dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Carried {
    /// In the initial INVITE or its provisionals and final: the first in a
    /// dialog opens the session; a later one continues it.
    Opening,
    /// In a later request of the dialog, or the initial ACK.
    InDialog,
    /// In a response of the dialog to the leg's peer: the same author's same
    /// version as the last restatement, in no newer exchange that peer opened
    /// (a repeated provisional, the final repeating what a reliable
    /// provisional or a nested UPDATE/PRACK exchange already carried), is the
    /// same description. A description in a request, or in the response to a
    /// newer exchange the peer opened (its INVITE, offerless included, or its
    /// UPDATE offer), is a new version. The author's own description restated
    /// in place repeats on what the peer holds instead, wherever it stands.
    Answering,
    /// Outside any exchange: a method that negotiates nothing
    /// ([`Exchange::negotiates`]), or a response of 300 or more, which
    /// describes capabilities (RFC 3261 §13.2.1 / §21.4.26): left as written,
    /// recorded nowhere.
    Outside,
}

impl Carried {
    /// A description in a `method` request, or in a response of `status` to
    /// one, `within_dialog` or in the initial INVITE's exchange.
    pub(super) fn of(method: &Method, status: Option<u16>, within_dialog: bool) -> Self {
        match (exchange(method).negotiates, status) {
            (false, _) => Self::Outside,
            (true, Some(s)) if s >= 300 => Self::Outside,
            (true, _) if within_dialog => Self::InDialog,
            (true, _) => Self::Opening,
        }
    }

    /// A description in a response of `status` to a `method` request of the
    /// dialog, relayed back to the peer that sent the request.
    pub(super) fn answering(method: &Method, status: u16) -> Self {
        match Self::of(method, Some(status), true) {
            Self::InDialog => Self::Answering,
            other => other,
        }
    }

    pub(super) fn in_dialog(self) -> bool {
        matches!(self, Self::InDialog | Self::Answering)
    }
}

/// Whether a description answers an offer of the peer it goes to (RFC 3264
/// §6), and which: the one whose m-lines it then carries, position by
/// position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Answers<'a> {
    /// No offer of the peer's: an offer, or a description outside any
    /// exchange.
    Nothing,
    /// The offer the peer made in a request this stack relayed, as it left
    /// on the other leg ([`call::RequestRecord::offer_crossed`]).
    Crossed(&'a PeerDescribed),
    /// `offer`, the peer's offer as the peer sent it.
    Offer(&'a [u8]),
    /// An offer of the peer's the stack holds no reading of (an ACK's answer
    /// where no offer of the 2xx awaits it, an offer that crossed unread): the
    /// description goes back to the author of a laid one without the m-lines
    /// rejected in the slots that author never described, the stack's own
    /// padding of the offer ([`sip_message::Undescribed::Dropped`]).
    Unread,
    /// None any more: a reliable provisional already carried the answer to the
    /// offer of the INVITE the description's response is to (RFC 3262 §5),
    /// and the peer ignores any later description there (RFC 3261 §13.2.1).
    /// It leaves as the description the peer holds, byte for byte
    /// ([`LaterResponse::Repeats`]).
    Given,
}

/// What a method's messages are to the offer/answer exchange of their dialog
/// (RFC 3264 §4, RFC 3262 §5, RFC 3311 §5): one row per method.
#[derive(Clone, Copy)]
struct Exchange {
    /// A description in its request, or in a response below 300 to it, rides
    /// the exchange; any other is outside it ([`Carried::Outside`]).
    negotiates: bool,
    /// Its request carries an offer, which a 2xx relayed back for it answers.
    offers: bool,
    /// A response this stack gives to its request answers the offer the
    /// request carries, which then reaches no other leg.
    answered_here: bool,
}

/// The row of `method` in the method table.
fn exchange(method: &Method) -> Exchange {
    match method {
        Method::Invite | Method::Update => {
            Exchange { negotiates: true, offers: true, answered_here: true }
        }
        Method::Prack => Exchange { negotiates: true, offers: true, answered_here: false },
        Method::Ack => Exchange { negotiates: true, offers: false, answered_here: false },
        _ => Exchange { negotiates: false, offers: false, answered_here: false },
    }
}

/// A request of `method` can carry an offer: an INVITE, an UPDATE, a PRACK
/// (RFC 3262 §5, RFC 3311 §5.1); no other method's body is one (RFC 3264 §4).
pub(crate) fn offers_in(method: &Method) -> bool {
    exchange(method).offers
}

/// A description's role in its exchange: where it stands, and the peer's
/// offer it answers.
#[derive(Clone, Copy, Debug)]
pub(super) struct Role<'a> {
    pub(super) carried: Carried,
    pub(super) answers: Answers<'a>,
}

/// The role of a description riding `rides`, where `later` is what it
/// carries as a later response ([`later`]): a response repeating the session
/// the peer holds answers nothing any more ([`Answers::Given`]).
pub(super) fn role<'a>(rides: Rides<'a>, later: Option<LaterResponse>) -> Role<'a> {
    let repeats = later == Some(LaterResponse::Repeats);
    match rides {
        Rides::CallerInviteResponse { invite, status } => Role {
            carried: Carried::of(&Method::Invite, Some(status), false),
            answers: match invite.sdp() {
                _ if repeats => Answers::Given,
                Some(offer) => Answers::Offer(offer),
                None => Answers::Nothing,
            },
        },
        Rides::RelayedResponse { record, status, .. } => {
            let method = Method::from_wire(&record.method);
            Role {
                carried: Carried::answering(&method, status),
                answers: match record.offer_crossed.as_deref() {
                    _ if repeats => Answers::Given,
                    Some(crossed) => Answers::Crossed(crossed),
                    None if record.offered && offers_in(&method) => Answers::Unread,
                    None => Answers::Nothing,
                },
            }
        }
        Rides::OwnResponse { request, status } => Role {
            carried: Carried::of(request.method(), Some(status), request.to().tag().is_some()),
            answers: match request.sdp() {
                Some(offer) if exchange(request.method()).answered_here => Answers::Offer(offer),
                _ => Answers::Nothing,
            },
        },
        Rides::Request { method, answers } => Role {
            carried: Carried::of(method, None, true),
            answers: answers.map_or(Answers::Nothing, Answers::Offer),
        },
        Rides::Ack { owed } => Role {
            carried: Carried::of(&Method::Ack, None, true),
            answers: owed.map_or(Answers::Unread, Answers::Offer),
        },
    }
}

/// What a response riding `rides`, by `author` and stating `stated`, carries
/// toward `leg_id`'s peer on its dialog `dialog` once a reliable provisional
/// shown there carried the answer to the offer of the INVITE the response is
/// to (RFC 3262 §5): a later description the peer ignores
/// ([`later_response`]). `None` before that answer, for an offerless INVITE,
/// for any message but a response to an INVITE, and where the session the
/// peer holds is another author's: the response then answers the INVITE's
/// offer (RFC 3264 §6). The caller's INVITE is shown in `dialog`; a relayed
/// INVITE's in the dialog its originator named.
pub(super) fn later(
    call: &mut Call,
    leg_id: &str,
    dialog: Option<&DialogId>,
    author: Author<'_>,
    rides: Rides<'_>,
    stated: Option<&[u8]>,
) -> Option<LaterResponse> {
    let (shown, cseq, on) = match rides {
        Rides::CallerInviteResponse { invite, .. } => {
            invite.sdp()?;
            let on = dialog?;
            (on.our_tag.clone(), i64::from(invite.cseq().seq()), Some(on))
        }
        Rides::RelayedResponse { record, .. } => {
            if Method::from_wire(&record.method) != Method::Invite || !record.offered {
                return None;
            }
            (shown_tag_of(record)?, record.inbound_cseq, dialog)
        }
        Rides::OwnResponse { .. } | Rides::Request { .. } | Rides::Ack { .. } => return None,
    };
    if !b2bua_sdk::open_offer::answer_shown(call, &shown, cseq) {
        return None;
    }
    later_response(call, leg_id, on, author, stated)
}

/// Record what a message riding `rides`, by `author` toward `leg_id`'s peer,
/// tells of the peer's offers, whatever description it carries: a 2xx
/// relayed back for a request that carried an offer
/// ([`Exchange::offers`]) completes that exchange on the dialog it answered
/// ([`note_offer_answered`], RFC 3264 §4); a response this stack gives to a
/// request whose offer it answers ([`Exchange::answered_here`]) keeps that
/// offer from every other leg ([`note_absorbed_offer`]).
pub(super) fn note_answered(call: &mut Call, leg_id: &str, author: Author<'_>, rides: Rides<'_>) {
    match rides {
        Rides::RelayedResponse { record, status, answered_on } => {
            let offers = offers_in(&Method::from_wire(&record.method));
            let completes = record.offered && (200..300).contains(&status) && offers;
            if let (true, Some(responder)) = (completes, author.leg()) {
                note_offer_answered(call, responder, answered_on);
            }
        }
        Rides::OwnResponse { request, .. } => {
            let offer = request.sdp().filter(|_| exchange(request.method()).answered_here);
            if let Some(offer) = offer {
                note_absorbed_offer(call, leg_id, offer);
            }
        }
        Rides::CallerInviteResponse { .. } | Rides::Request { .. } | Rides::Ack { .. } => {}
    }
}
