//! A description crossing an anchored call: moved onto the relay's side
//! facing the leg it leaves on, and what its author states noted for that
//! author's side ([`sip_message::anchored_stream`], [`super::exchange`]).

use call::{Call, DialogId, Leg};
use sip_message::{anchor_description, anchored_stream, Bytes};

use super::{anchor_of, facing, session_owed, set_anchor, EarlyKey, Statement};
use crate::effects::{OutboundBody, OutboundSipEffect};
use crate::rules::relay::body::{request_description, spliced};
use crate::rules::relay::{description_in, Author, Carried, Leaving};

/// `leaving`, its session description written by `author`, as it leaves on
/// `leg_id` of an anchored `call` inside its dialog `dialog`: that
/// description moved onto the side facing `leg_id`, in the body's place for
/// it ([`sip_message::DescriptionAt::restated`]), the author's side noting
/// what a peer author states. A description outside any exchange, a body
/// holding none, a body the restatement refuses and a call carrying no
/// anchor leave as they are.
pub fn anchor_on_leg(
    call: &mut Call,
    leg_id: &str,
    dialog: Option<&DialogId>,
    author: Author<'_>,
    carried: Carried,
    leaving: Leaving,
) -> Leaving {
    let at = description_in(&leaving.body, leaving.content_type.as_ref(), &leaving.headers);
    let Some(at) = at.filter(|_| carried != Carried::Outside) else {
        return leaving;
    };
    let early = match author {
        Author::Leg(from) => spoken_in(call, from, leg_id, dialog),
        Author::Stack => None,
    };
    let body =
        spliced(leaving.body, &at, |sdp| anchored(call, leg_id, author, early, carried, sdp));
    Leaving { body, ..leaving }
}

/// The INVITE `effect` dials on `leg` of an anchored `call`, its
/// description, written by `by` (`None`: the caller, her INVITE's
/// description), moved onto the callee side in the body's place for it and
/// what a peer author states noted. The leg's record of the INVITE is
/// rebound to the moved bytes, so every copy a node sends from the record is
/// the INVITE that left (RFC 3261 §17.1.1.2). A body holding no description,
/// and one the restatement refuses, leave as they are.
pub fn anchor_dialled_invite(
    call: &mut Call,
    leg: &mut Leg,
    by: Option<Author<'_>>,
    effect: &mut OutboundSipEffect,
) {
    let OutboundBody::Request(req) = &effect.body else { return };
    if !session_owed(call) {
        return;
    }
    let Some(at) = request_description(req) else { return };
    let caller = call.a_leg.leg_id.clone();
    let author = by.unwrap_or(Author::Leg(&caller));
    let body = spliced(req.body().to_vec(), &at, |sdp| {
        anchored(call, &leg.leg_id, author, None, Carried::Opening, sdp)
    });
    if body == req.body().as_ref() {
        return;
    }
    if let Ok(dialled) = req.thaw().with_body(Bytes::from(body)).freeze() {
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
