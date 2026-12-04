//! A request on another home than its dialog's leg (ADR-0077): on a node of
//! several homes, an in-dialog request whose leg lives on another home than
//! the one it arrived on acts on nothing of its call, whatever call mark its
//! Request-URI bears. It is judged at ingress, before its call is touched,
//! any cap counts it or its transaction is attributed: answered 481 from the
//! home it reached (RFC 3261 §12.2.2), an ACK dropped, and counted.

use call::{Call, Leg};
use sip_message::{Method, SipMessage, SipRequest};
use sip_txn::HomeId;

use super::reply_to::reply_to;
use super::resolve::Resolution;
use super::responses::build_481;
use super::RouterCtx;
use crate::config::B2buaConfig;
use b2bua_sdk::event::CallEvent;

/// Whether `req`, arrived on the home at place `home`, belongs to a leg of
/// `call` living on another home: the leg `marked` its call mark names, the
/// one the dialog gate judges it on, is not on `home`; or legs hold its
/// Call-ID, its dialog's (RFC 3261 §12), and none of them is on `home`.
pub(super) fn is_off_home(
    config: &B2buaConfig,
    call: &Call,
    req: &SipRequest,
    marked: Option<&str>,
    home: u8,
) -> bool {
    let on_home = |leg: &Leg| config.home_index(leg.home.as_deref()) == Some(home);
    let marked = marked.and_then(|leg_id| call::helpers::find_leg(call, leg_id));
    if marked.is_some_and(|leg| !on_home(leg)) {
        return true;
    }
    let call_id = req.call_id().as_str();
    let mut own = std::iter::once(&call.a_leg).chain(&call.b_legs).filter(|l| l.call_id == call_id);
    own.next().is_some_and(|first| !on_home(first) && !own.any(on_home))
}

/// Refuse the request `event` carries, resolved by `res` to the resident
/// call `call_ref`, when it belongs to a leg of another home than the one it
/// arrived on ([`is_off_home`]), the leg its mark names being the one `res`
/// states unless the SIP index found the call; whether it was. A node of
/// one home, an initial INVITE and a call not resident here are never
/// judged.
pub(super) async fn refused(
    ctx: &RouterCtx,
    event: &CallEvent,
    res: &Resolution,
    call_ref: &str,
) -> bool {
    if ctx.config.home_count() == 1 || res.initial_invite {
        return false;
    }
    let CallEvent::Sip { message, src, home, .. } = event else { return false };
    let SipMessage::Request(req) = message.as_ref() else { return false };
    let Some(call) = ctx.state.resident(call_ref) else { return false };
    let marked = res.indexed.is_none().then_some(res.source_leg_id.as_str());
    if !is_off_home(&ctx.config, &call, req, marked, *home) {
        return false;
    }
    ctx.metrics.bump_wrong_home_request();
    if req.method() == Method::Ack {
        return true;
    }
    let tag = req.to().tag().is_none().then(|| ctx.stateless_tagger.for_request(req).0);
    if let Ok(answer) = build_481(req, tag.as_deref()) {
        let _ = ctx.txn.send_response_on(answer, reply_to(req, *src), HomeId::new(*home)).await;
    }
    true
}
