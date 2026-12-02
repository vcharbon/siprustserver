//! A description crossing an anchored call: moved onto the relay's side
//! facing the leg it leaves on, and what its author states noted for that
//! author's side ([`sip_message::anchored_stream`], [`super::exchange`]).

use std::ops::Range;

use call::{Call, DialogId, Leg};
use sip_message::{anchor_description, anchored_stream, Bytes};

use super::{anchor_of, facing, session_owed, set_anchor, EarlyKey, Statement};
use crate::effects::{OutboundBody, OutboundSipEffect};
use crate::rules::relay::{Author, Carried};

/// `body`, holding a description at `description` written by `author`, as it
/// leaves on `leg_id` of an anchored `call` inside its dialog `dialog`, with
/// where `body` then holds the description: moved onto the side facing
/// `leg_id`, the author's side noting what a peer author states. A
/// description outside any exchange, a body holding none, and a call
/// carrying no anchor leave as they are.
pub fn anchor_on_leg(
    call: &mut Call,
    leg_id: &str,
    dialog: Option<&DialogId>,
    author: Author<'_>,
    carried: Carried,
    body: Vec<u8>,
    description: Option<Range<usize>>,
) -> (Vec<u8>, Option<Range<usize>>) {
    let Some(range) = description.clone().filter(|_| carried != Carried::Outside) else {
        return (body, description);
    };
    let early = match author {
        Author::Leg(from) => spoken_in(call, from, leg_id, dialog),
        Author::Stack => None,
    };
    let moved =
        body.get(range.clone()).and_then(|sdp| anchored(call, leg_id, author, early, carried, sdp));
    let Some(moved) = moved else {
        return (body, description);
    };
    let mut joined = Vec::with_capacity(body.len().saturating_sub(range.len()) + moved.len());
    joined.extend(body.iter().take(range.start));
    joined.extend_from_slice(&moved);
    joined.extend(body.iter().skip(range.end));
    let at = range.start..range.start.saturating_add(moved.len());
    (joined, Some(at))
}

/// The INVITE `effect` dials on `leg` of an anchored `call`, its
/// description, written by `by` (`None`: the caller, her INVITE's
/// description), moved onto the callee side and what a peer author states
/// noted. The leg's record of the INVITE is rebound to the moved bytes, so
/// every copy a node sends from the record is the INVITE that left
/// (RFC 3261 §17.1.1.2). A body that is not one description whole (a
/// multipart body) leaves as it is.
pub fn anchor_dialled_invite(
    call: &mut Call,
    leg: &mut Leg,
    by: Option<Author<'_>>,
    effect: &mut OutboundSipEffect,
) {
    let OutboundBody::Request(req) = &effect.body else { return };
    if !session_owed(call) || req.sdp_range() != Some(0..req.body().len()) {
        return;
    }
    let caller = call.a_leg.leg_id.clone();
    let author = by.unwrap_or(Author::Leg(&caller));
    let Some(moved) = anchored(call, &leg.leg_id, author, None, Carried::Opening, req.body())
    else {
        return;
    };
    if let Ok(dialled) = req.thaw().with_body(Bytes::from(moved)).freeze() {
        call::helpers::restate_leg_invite(leg, req.image(), dialled.image());
        effect.body = OutboundBody::Request(dialled);
    }
}

/// `sdp`, standing `carried`, moved onto the side of `call`'s anchor facing
/// `leg_id`, the side facing a peer `author` noting what it states inside
/// the early dialog `early` where it spoke in one ([`super::exchange`]);
/// `None` when `call` carries no anchor.
fn anchored(
    call: &mut Call,
    leg_id: &str,
    author: Author<'_>,
    early: Option<EarlyKey>,
    carried: Carried,
    sdp: &[u8],
) -> Option<Vec<u8>> {
    let mut anchor = anchor_of(call)?;
    let moved = anchor_description(sdp, anchor.side(facing(call, leg_id)).local);
    if let Author::Leg(from) = author {
        let before = anchor.clone();
        let stated = anchored_stream(sdp).map(Statement::from);
        super::exchange::note(&mut anchor, facing(call, from), early, carried, stated);
        if anchor != before {
            set_anchor(call, &anchor);
        }
    }
    Some(moved)
}

/// The early dialog of `from`, a leg the stack dials, that a description
/// leaving on the caller's leg `leg_id` inside her dialog `dialog` was
/// spoken in: the callee dialog of `from` that dialog fronts, the one it
/// showed last where it fronts several (RFC 3261 §12.1.2). `None` for a
/// description that leaves on another leg or names no such dialog.
fn spoken_in(call: &Call, from: &str, leg_id: &str, dialog: Option<&DialogId>) -> Option<EarlyKey> {
    if call.a_leg.leg_id != leg_id || call.a_leg.leg_id == from {
        return None;
    }
    let ours = &dialog?.our_tag;
    let front = call.a_leg.dialogs.iter().find(|d| d.our_tag == *ours)?;
    let fronted = front.fronts.iter().rev().find(|f| f.leg_id == from)?;
    Some(EarlyKey::new(from, fronted.peer_tag.clone()))
}
