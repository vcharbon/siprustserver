//! A callee's unreliable INVITE provisional whose description a later offer
//! in its early dialog superseded: it reaches the caller without it, so her
//! dialog never goes back a version (RFC 3264 §8).

use b2bua_sdk::model::{MessageTransform, RuleContext};
use b2bua_sdk::provisional::reliable_rseq;
use sip_message::parse_origin;

use super::sdp_session::origin_of;

/// How the event's INVITE provisional is relayed toward the caller: without
/// its body where it is unreliable and describes an older version of the
/// session than this stack last sent on the caller-facing dialog fronting its
/// early dialog, as it came otherwise. A later offer there superseded that
/// description, and a caller holding an answer ignores it (RFC 3261 §13.2.1);
/// the provisional still rings. A reliable one is the answer itself (RFC 3262
/// §5).
pub fn provisional_transform(ctx: &RuleContext) -> MessageTransform {
    MessageTransform { drop_body: superseded_toward_caller(ctx), ..MessageTransform::default() }
}

/// Whether the event's response is an unreliable provisional describing an
/// older version of the session the fronting caller-facing dialog holds.
fn superseded_toward_caller(ctx: &RuleContext) -> bool {
    let Some(resp) = ctx.response() else { return false };
    let Some(now) = resp.sdp().and_then(parse_origin) else { return false };
    if reliable_rseq(resp).is_some() {
        return false;
    }
    let b_tag = resp.to().tag().unwrap_or_default();
    let Some(dialog) = ctx.call.fronting_dialog(ctx.source_leg_id, b_tag) else { return false };
    let a_leg = ctx.call.a_leg();
    let held = dialog.sdp_session.as_ref().unwrap_or(&a_leg.sdp_session);
    held.sent_origin.as_deref().and_then(origin_of).is_some_and(|held| {
        now.identifies_same_session(&held) && now.session_version < held.session_version
    })
}
