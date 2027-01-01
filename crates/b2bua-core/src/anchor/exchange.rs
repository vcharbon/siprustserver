//! Where each side's party receives and which way its stream flows, exchange
//! by exchange (RFC 3264 §8). A description of the initial INVITE's
//! exchange, and the first a side's party states, take effect as they
//! cross: no earlier address stands.
//! Inside the dialog what an offer states is held ([`HeldOffer`]) until its
//! answer crosses, the session staying as it was meanwhile (§8.3.1): in a
//! 2xx, a provisional that reaches the offerer reliable (RFC 3262), an ACK,
//! or a PRACK or UPDATE exchange; a provisional that reaches it unreliable
//! previews the answer and settles nothing ([`previewing`]). A refusal of
//! the offer (RFC 3261 §14.1) or a new exchange drops it.

use call::Call;

use super::early::{self, EarlyKey};
use super::{
    anchor_of, facing, set_anchor, AnchorSideId, CallAnchor, HeldOffer, PartyKey, Statement,
};
use crate::rules::relay::Carried;

/// `anchor`, `side`'s party having stated `stated` (`None`: no stream to
/// anchor) in a description standing `carried`, inside the early dialog
/// `early` where the callee side's party spoke in one before the answer.
/// What an early dialog states in the initial INVITE's exchange the table
/// took as the response arrived ([`super::callee_responded`]): it is not
/// noted again here.
pub(super) fn note(
    anchor: &mut CallAnchor,
    side: AnchorSideId,
    early: Option<EarlyKey>,
    carried: Carried,
    stated: Option<Statement>,
) {
    let early = early.filter(|_| side == AnchorSideId::Callee && !anchor.answered);
    if carried == Carried::Opening && early.is_some() {
        return;
    }
    if carried != Carried::Opening {
        match anchor.offered.take() {
            Some(offer) if offer.side != side => {
                settle(anchor, offer.side, offer.early, offer.stated);
                settle(anchor, side, early, stated);
                return;
            }
            _ if holds_far(anchor, side, early.as_ref()) => {
                anchor.offered = Some(HeldOffer { side, stated, early });
                return;
            }
            _ => {}
        }
    }
    settle(anchor, side, early, stated);
}

/// `anchor`, `side`'s party having stated `stated`, inside the early dialog
/// `early` where one is named, in an offer the stack answers itself: it is in
/// effect at once.
pub(super) fn answered_here(
    anchor: &mut CallAnchor,
    side: AnchorSideId,
    early: Option<EarlyKey>,
    stated: Statement,
) {
    settle(anchor, side, early, Some(stated));
}

/// Whether `side`'s party, inside the early dialog `early` where one is
/// named, holds a far address already: a description it states then is an
/// offer, held until answered.
fn holds_far(anchor: &CallAnchor, side: AnchorSideId, early: Option<&EarlyKey>) -> bool {
    match early {
        Some(key) => anchor.early.iter().any(|d| d.dialog == *key && d.stated.is_some()),
        None => anchor.side(side).far.is_some(),
    }
}

/// `side`'s party states `stated`: its direction, and where it receives,
/// where it names that; inside the early dialog `early` where the callee
/// side's party spoke in one before the answer.
fn settle(
    anchor: &mut CallAnchor,
    side: AnchorSideId,
    early: Option<EarlyKey>,
    stated: Option<Statement>,
) {
    let Some(stated) = stated else { return };
    if let Some(key) = early.filter(|_| side == AnchorSideId::Callee && !anchor.answered) {
        early::stated_inside(anchor, &key, stated);
        return;
    }
    let side = anchor.side_mut(side);
    side.direction = stated.direction;
    side.rtcp_mux = stated.rtcp_mux;
    side.speaks_under(stated.key);
    if let Some(far) = stated.far {
        side.far = Some(far);
    }
}

/// `cross(call)`, the crossing of a description that previews an answer
/// inside the dialog (a provisional the offerer receives unreliable,
/// RFC 3262 §1),
/// with `call`'s anchor as it was before: the description is moved onto
/// the relay as any is, and settles no offer and moves no side. A call
/// carrying no anchor is left as `cross` makes it.
pub fn previewing<R>(call: &mut Call, cross: impl FnOnce(&mut Call) -> R) -> R {
    let held = anchor_of(call);
    let crossed = cross(call);
    if let Some(anchor) = held {
        set_anchor(call, &anchor);
    }
    crossed
}

/// `call` with no offer held: a new exchange opened on one of its legs. A
/// call holding none, or carrying no anchor, is left as it is.
pub fn exchange_opened(call: &mut Call) {
    drop_offer(call, |_| true);
}

/// `call` with the offer of `leg_id`'s party dropped, refused by a non-2xx
/// final. Any other offer, a call holding none and a call carrying no
/// anchor are left as they are.
pub fn offer_refused(call: &mut Call, leg_id: &str) {
    let side = facing(call, leg_id);
    drop_offer(call, |offer| offer.side == side);
}

/// Whether the offer held of `leg_id`'s party leaves its side where it stands,
/// its address, direction, RTCP multiplexing and, secured, key: what a
/// description moved onto the relay no longer shows. True on a call carrying no anchor; false where an
/// anchored call holds no offer of that party, or one of no stream to anchor.
pub fn offer_moves_nothing(call: &Call, leg_id: &str) -> bool {
    let Some(anchor) = anchor_of(call) else { return true };
    let standing = anchor.side(facing(call, leg_id));
    let offer = anchor.offered.as_ref().filter(|o| o.side == facing(call, leg_id));
    offer.and_then(|o| o.stated).is_some_and(|stated| {
        stated.far.is_none_or(|far| standing.far == Some(far))
            && stated.direction == standing.direction
            && stated.rtcp_mux == standing.rtcp_mux
            && standing.secured.as_ref().is_none_or(|secured| keeps_key(secured.in_use, stated.key))
    })
}

/// Whether `stated` speaks under the key and the suite of `in_use`, under any
/// tag.
fn keeps_key(in_use: Option<PartyKey>, stated: Option<PartyKey>) -> bool {
    let spoken = |line: PartyKey| (line.suite, line.handle);
    in_use.is_some() && in_use.map(spoken) == stated.map(spoken)
}

/// `call` with its held offer dropped where `refused` holds of it.
fn drop_offer(call: &mut Call, refused: impl Fn(&HeldOffer) -> bool) {
    let Some(mut anchor) = anchor_of(call) else { return };
    if anchor.offered.as_ref().is_some_and(refused) {
        anchor.offered = None;
        set_anchor(call, &anchor);
    }
}

#[cfg(test)]
#[path = "exchange/tests.rs"]
mod tests;
