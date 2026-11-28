//! A description crossing an anchored call: moved onto the relay's side
//! facing the leg it leaves on, and its author's address noted as that
//! author's side's far address ([`sip_message::anchored_stream`]).

use std::ops::Range;

use call::Call;
use sip_message::{anchor_description, anchored_stream, Bytes};

use super::{anchor_of, facing, set_anchor};
use crate::effects::{OutboundBody, OutboundSipEffect};
use crate::rules::relay::{Author, Carried};

/// `body`, holding a description at `description` written by `author`, as it
/// leaves on `leg_id` of an anchored `call`, with where `body` then holds the
/// description: moved onto the side facing `leg_id`, the author's side noting
/// where a peer author receives. A description outside any exchange, a body
/// holding none, and a call carrying no anchor leave as they are.
pub fn anchor_on_leg(
    call: &mut Call,
    leg_id: &str,
    author: Author<'_>,
    carried: Carried,
    body: Vec<u8>,
    description: Option<Range<usize>>,
) -> (Vec<u8>, Option<Range<usize>>) {
    let Some(range) = description.clone().filter(|_| carried != Carried::Outside) else {
        return (body, description);
    };
    let Some(moved) = body.get(range.clone()).and_then(|sdp| anchored(call, leg_id, author, sdp))
    else {
        return (body, description);
    };
    let mut joined = Vec::with_capacity(body.len().saturating_sub(range.len()) + moved.len());
    joined.extend(body.iter().take(range.start));
    joined.extend_from_slice(&moved);
    joined.extend(body.iter().skip(range.end));
    let at = range.start..range.start.saturating_add(moved.len());
    (joined, Some(at))
}

/// The INVITE `effect` dials on `leg_id` of an anchored `call`, its
/// description, the caller's, moved onto the callee side and the caller's
/// address noted. A body that is not one description whole (a multipart
/// body) leaves as it is.
pub fn anchor_dialled_invite(call: &mut Call, leg_id: &str, effect: &mut OutboundSipEffect) {
    let OutboundBody::Request(req) = &effect.body else { return };
    if req.sdp_range() != Some(0..req.body().len()) {
        return;
    }
    let caller = call.a_leg.leg_id.clone();
    let Some(moved) = anchored(call, leg_id, Author::Leg(&caller), req.body()) else { return };
    if let Ok(dialled) = req.thaw().with_body(Bytes::from(moved)).freeze() {
        effect.body = OutboundBody::Request(dialled);
    }
}

/// `sdp` moved onto the side of `call`'s anchor facing `leg_id`, the side
/// facing a peer `author` noting where it receives; `None` when `call`
/// carries no anchor or `sdp` does not read.
fn anchored(call: &mut Call, leg_id: &str, author: Author<'_>, sdp: &[u8]) -> Option<Vec<u8>> {
    let mut anchor = anchor_of(call)?;
    let moved = anchor_description(sdp, anchor.side(facing(call, leg_id)).local)?;
    if let (Author::Leg(from), Some(far)) = (author, anchored_stream(sdp)) {
        let side = anchor.side_mut(facing(call, from));
        if side.far != Some(far) {
            side.far = Some(far);
            set_anchor(call, &anchor);
        }
    }
    Some(moved)
}
