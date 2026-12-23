//! A message naming no leg of its call on the home it arrived on (ADR-0080
//! §4): on a node of several homes, an in-dialog request whose leg lives on
//! another home, or whose call mark names no leg of the call, acts on nothing
//! of its call, and neither does such a response no client transaction of
//! its arrival home owns, nor a new INVITE on the call's identity that no leg
//! on its arrival home holds. A leg lives on its home whatever its state.
//! Each is judged at ingress, before the router stamps its call, counts it
//! toward a cap or attributes its transaction: a request answered 481 from
//! the home it reached (RFC 3261 §12.2.2), the new INVITE 500 as an identity
//! in use, an ACK and a response dropped, and counted. A new INVITE that
//! queued before its identity's call was resident is judged again by its own
//! turn, first.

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
/// place `home`, names no leg of `call` on that home: the leg `marked` its
/// call mark names, the one the dialog gate judges it on, is not a leg of
/// `home`; or legs hold its Call-ID, its dialog's (RFC 3261 §12), and none of
/// them lives on `home`; or no leg holds it and no mark names one.
pub(super) fn is_off_home(
    config: &B2buaConfig,
    call: &Call,
    call_id: &str,
    marked: Option<&str>,
    home: u8,
) -> bool {
    if let Some(leg_id) = marked {
        let leg = call::helpers::find_leg(call, leg_id);
        if !leg.is_some_and(|leg| lives_on(config, leg, home)) {
            return true;
        }
    }
    if !legs(call).any(|leg| leg.call_id == call_id) {
        return marked.is_none();
    }
    !holds_on_home(config, call, call_id, home)
}

/// Whether `req`, an initial INVITE arrived on the home at place `home`,
/// falls on the identity of the resident call `call_ref` from another home:
/// on a node of several homes, no leg of that call holding its Call-ID lives
/// on its arrival home ([`is_off_home`]). Such an INVITE is refused as an
/// identity in use from that home, bare: no rewrite point is handed the call
/// for it, and nothing of the call is touched.
pub(super) fn is_initial_invite_off_home(
    ctx: &RouterCtx,
    call_ref: &str,
    req: &SipRequest,
    home: u8,
) -> bool {
    if ctx.config.home_count() == 1 {
        return false;
    }
    ctx.state
        .resident(call_ref)
        .is_some_and(|call| is_off_home(&ctx.config, &call, req.call_id().as_str(), None, home))
}

/// Refuse the message `event` carries, resolved by `res` to the resident
/// call `call_ref`, when it names no leg of that call on the home it arrived
/// on ([`is_off_home`]), the leg its mark names being the one `res` states
/// unless the SIP index found the call; whether it was. A response that
/// answered a client transaction, `matched_client_txn`, is its home's. An
/// initial INVITE is judged by [`is_initial_invite_off_home`]. A node of one
/// home and a call not resident here are never judged.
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
    if res.initial_invite {
        let SipMessage::Request(req) = message.as_ref() else { return false };
        if !is_initial_invite_off_home(ctx, call_ref, req, *home) {
            return false;
        }
        let mut ids = ctx.id_gen.turn();
        refuse_identity_in_use(ctx, None, req, (*src, *home), &mut ids).await;
        return true;
    }
    let Some(call) = ctx.state.resident(call_ref) else { return false };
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
    let tag = req.to().tag().is_none().then(|| ctx.stateless_tagger.for_request(req));
    if let Ok(answer) = build_481(req, tag.as_deref()) {
        let _ = ctx
            .txn
            .send_response_on(answer, reply_to(&ctx.txn, req, (src, home)), HomeId::new(home))
            .await;
    }
}

#[cfg(test)]
#[path = "wrong_home_tests.rs"]
mod tests;
