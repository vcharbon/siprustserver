//! The lost datagrams a load call's actors read ([`LostMessage`]), as the
//! store states them: each lost copy, and each held unreliable provisional
//! above 100, which its taker may discard behind the final (RFC 3262 §3), so
//! the actor's re-ring reads it as lost.

use rfc_rules::loss::{Fate, Side as Record};
use rfc_rules::Kind;
use scenario_harness::realcall::LostMessage;

use super::copies::{Copy, Touched};

/// Whether the actor reads copy `c` of `t` as lost.
pub(super) fn noted(t: &Touched, c: &Copy) -> bool {
    match c.fate {
        Fate::Lost => true,
        Fate::Held => !t.reliable && ringing(t),
        Fate::Delivered => false,
    }
}

fn ringing(t: &Touched) -> bool {
    matches!(t.ident.kind, Kind::Response { status } if (101..200).contains(&status))
}

/// The note of copy `c` of `t`, sent or taken by the lane of callee role
/// `leg` (`None`: the caller); `arrived` are the responses that lane took, in
/// arrival order, the first `c.arrived` of them before the copy.
pub(super) fn note(
    t: &Touched,
    c: &Copy,
    leg: Option<&str>,
    arrived: &[(u16, String)],
) -> LostMessage {
    let ident = &t.ident;
    let (method, status) = match &ident.kind {
        Kind::Request { method } => (Some(method.clone()), None),
        Kind::Response { status } => (None, Some(*status)),
    };
    LostMessage {
        leg: leg.map(str::to_string),
        inbound: t.record == Record::Taker,
        method,
        status,
        cseq_method: ident.cseq_method.clone(),
        sdp: t.sdp,
        reliable: t.reliable,
        to_tag: ident.to_tag.clone().unwrap_or_default(),
        call_id: ident.call_id.clone(),
        from_tag: ident.from_tag.clone().unwrap_or_default(),
        cseq: ident.cseq,
        arrived_before: arrived.iter().take(c.arrived).cloned().collect(),
    }
}
