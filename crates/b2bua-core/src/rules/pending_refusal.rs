//! The refusal of an in-dialog INVITE or UPDATE that a treatment holds off
//! while it is in flight (a release reroute, a promotion window).

use b2bua_sdk::model::{RuleAction, RuleContext};

/// The §14.2 / RFC 3311 §5.2 answer where an offer of the sender's is open on
/// the dialog ([`RuleContext::offer_refusal`]), else 491 Request Pending
/// (RFC 5407 §3.1: retry once the treatment settles). A bodyless UPDATE with
/// no request of this side's pending on the dialog changes no session and
/// crosses nothing a 491 could name (RFC 3261 §21.4.27): it is answered 200.
pub(crate) fn refuse_pending(ctx: &RuleContext) -> RuleAction {
    let target_refresh =
        ctx.request().is_some_and(|r| r.method() == "UPDATE" && r.body().is_empty());
    let (status, reason) = match ctx.offer_refusal() {
        Some(refusal) => return RuleAction::RefuseGlare { refusal },
        None if target_refresh && !ctx.sent_request_pending() => (200, "OK"),
        None => (491, "Request Pending"),
    };
    RuleAction::Respond { status, reason: reason.into(), body: vec![], content_type: None }
}
