//! A message on another home than its dialog's leg (ADR-0077): on a node of
//! several homes, an in-dialog request whose leg lives on another home than
//! the one it arrived on acts on nothing of its call, whatever call mark its
//! Request-URI bears, and neither does a response no client transaction of
//! its arrival home owns whose leg lives elsewhere, nor a new INVITE on the
//! call's identity that no leg on its arrival home holds. Each is judged at
//! ingress, before its call is touched, any cap counts it or its
//! transaction is attributed: a request answered 481 from the home it
//! reached (RFC 3261 §12.2.2), the new INVITE 500 as an identity in use, an
//! ACK and a response dropped, and counted.

use call::{Call, Leg};
use sip_message::{Method, SipMessage, SipRequest};
use sip_txn::HomeId;

use super::initial_turn::refuse_identity_in_use;
use super::reply_to::reply_to;
use super::resolve::Resolution;
use super::responses::build_481;
use super::RouterCtx;
use crate::config::B2buaConfig;
use b2bua_sdk::event::CallEvent;

/// Every leg of `call`, the caller's first.
fn legs(call: &Call) -> impl Iterator<Item = &Leg> {
    std::iter::once(&call.a_leg).chain(&call.b_legs)
}

/// Whether `leg` lives on the home at place `home` under `config`.
fn lives_on(config: &B2buaConfig, leg: &Leg, home: u8) -> bool {
    config.home_index(leg.home.as_deref()) == Some(home)
}

/// Whether a leg of `call` holding the Call-ID `call_id` lives on the home
/// at place `home`.
pub(super) fn holds_on_home(config: &B2buaConfig, call: &Call, call_id: &str, home: u8) -> bool {
    legs(call).any(|leg| leg.call_id == call_id && lives_on(config, leg, home))
}

/// Whether a message under the Call-ID `call_id`, arrived on the home at
/// place `home`, belongs to a leg of `call` living on another home: the leg
/// `marked` its call mark names, the one the dialog gate judges it on, is
/// not on `home`; or legs hold its Call-ID, its dialog's (RFC 3261 §12), and
/// none of them is on `home`.
pub(super) fn is_off_home(
    config: &B2buaConfig,
    call: &Call,
    call_id: &str,
    marked: Option<&str>,
    home: u8,
) -> bool {
    let marked = marked.and_then(|leg_id| call::helpers::find_leg(call, leg_id));
    if marked.is_some_and(|leg| !lives_on(config, leg, home)) {
        return true;
    }
    legs(call).any(|leg| leg.call_id == call_id) && !holds_on_home(config, call, call_id, home)
}

/// Refuse the message `event` carries, resolved by `res` to the resident
/// call `call_ref`, when it belongs to a leg of another home than the one it
/// arrived on ([`is_off_home`]), the leg its mark names being the one `res`
/// states unless the SIP index found the call; whether it was. A response
/// that answered a client transaction, `matched_client_txn`, is its home's.
/// An initial INVITE on the identity of the resident call, arriving on a
/// home where no leg holding its Call-ID lives, is refused as an identity in
/// use from that home. A node of one home and a call not resident here are
/// never judged.
pub(super) async fn refused(
    ctx: &RouterCtx,
    (event, matched_client_txn): (&CallEvent, bool),
    res: &Resolution,
    call_ref: &str,
) -> bool {
    if ctx.config.home_count() == 1 {
        return false;
    }
    let CallEvent::Sip { message, src, home, .. } = event else { return false };
    let Some(call) = ctx.state.resident(call_ref) else { return false };
    if res.initial_invite {
        let SipMessage::Request(req) = message.as_ref() else { return false };
        if !is_off_home(&ctx.config, &call, req.call_id().as_str(), None, *home) {
            return false;
        }
        let mut ids = ctx.id_gen.turn();
        refuse_identity_in_use(ctx, call_ref, req, (*src, *home), &mut ids).await;
        return true;
    }
    let marked = res.indexed.is_none().then_some(res.source_leg_id.as_str());
    let req = match message.as_ref() {
        SipMessage::Request(req) => req,
        SipMessage::Response(resp) => {
            let call_id = resp.call_id().as_str();
            if matched_client_txn || !is_off_home(&ctx.config, &call, call_id, marked, *home) {
                return false;
            }
            ctx.metrics.bump_wrong_home_response();
            return true;
        }
    };
    if !is_off_home(&ctx.config, &call, req.call_id().as_str(), marked, *home) {
        return false;
    }
    ctx.metrics.bump_wrong_home_request();
    if req.method() != Method::Ack {
        answer_481(ctx, req, (*src, *home)).await;
    }
    true
}

/// Answer `req`, from `src` on the home at place `home`, 481 from that home.
async fn answer_481(ctx: &RouterCtx, req: &SipRequest, (src, home): (std::net::SocketAddr, u8)) {
    let tag = req.to().tag().is_none().then(|| ctx.stateless_tagger.for_request(req).0);
    if let Ok(answer) = build_481(req, tag.as_deref()) {
        let _ = ctx.txn.send_response_on(answer, reply_to(req, src), HomeId::new(home)).await;
    }
}

#[cfg(test)]
#[path = "wrong_home_tests.rs"]
mod tests;
