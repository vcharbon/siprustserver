//! How a callee's INVITE provisional is relayed toward the caller: never
//! taking the caller-facing dialog back a version of its session (RFC 3264
//! §8, RFC 4566 §5.2).

use sip_message::{parse_origin, parse_origin_value};

use crate::model::{MessageTransform, RuleContext};

/// The transform relaying the event's INVITE provisional toward the caller:
/// without its session description where its `o=` names the session last sent
/// on the caller-facing dialog fronting the callee's, at a lower version; as it
/// came otherwise. The provisional itself goes, reliable or not (RFC 3262 §5).
pub fn relay_transform(ctx: &RuleContext) -> MessageTransform {
    MessageTransform { drop_description: goes_back_a_version(ctx), ..MessageTransform::default() }
}

/// Whether the event's response describes the session last sent on the
/// caller-facing dialog fronting the callee's early dialog, at a lower version
/// than its author's sequence there reached: the same five `o=` identity
/// fields, a smaller sess-version. Where the stack mended the callee's own
/// `o=` break there, that sequence is the callee's own
/// ([`call::DialogSdpSession::authors_last_origin`]).
fn goes_back_a_version(ctx: &RuleContext) -> bool {
    let Some(resp) = ctx.response() else { return false };
    let Some(now) = resp.sdp().and_then(parse_origin) else { return false };
    let b_tag = resp.to().tag().unwrap_or_default();
    let Some(dialog) = ctx.call.fronting_dialog(ctx.source_leg_id, b_tag) else { return false };
    let sent = dialog.sdp_session.as_ref().and_then(|s| s.authors_last_origin());
    sent.and_then(parse_origin_value).is_some_and(|sent| {
        now.identifies_same_session(&sent) && now.session_version < sent.session_version
    })
}
