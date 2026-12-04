//! A message naming no live leg of its call on the home it arrived on
//! (ADR-0077 §4): on a node of several homes, an in-dialog request whose leg
//! lives on another home, has failed or has ended, or whose call mark names
//! no leg of the call, acts on nothing of its call, and neither does such a
//! response no client transaction of its arrival home owns, nor a new INVITE
//! on the call's identity that no live leg on its arrival home holds. Each is
//! judged at ingress, before the router stamps its call, counts it toward a
//! cap or attributes its transaction: a request answered 481 from the home
//! it reached (RFC 3261 §12.2.2), the new INVITE 500 as an identity in use,
//! an ACK and a response dropped, and counted.

use call::{Call, Leg, LegState};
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

/// Whether `leg` is live: being set up (its INVITE awaits a final), confirmed,
/// or being ended by this stack with an answer still owed to it (its BYE or
/// its CANCEL in flight, [`Leg::is_resolved`] false). A leg whose INVITE took
/// a non-2xx final, or whose dialog a BYE ended, is not.
pub(super) fn is_live(leg: &Leg) -> bool {
    leg.state() != LegState::Terminated || !leg.is_resolved()
}

/// Whether `leg` is live and lives on the home at place `home` under
/// `config`.
fn live_on(config: &B2buaConfig, leg: &Leg, home: u8) -> bool {
    is_live(leg) && config.home_index(leg.home.as_deref()) == Some(home)
}

/// Whether a live leg of `call` holding the Call-ID `call_id` lives on the
/// home at place `home`.
pub(super) fn live_holder_on_home(
    config: &B2buaConfig,
    call: &Call,
    call_id: &str,
    home: u8,
) -> bool {
    legs(call).any(|leg| leg.call_id == call_id && live_on(config, leg, home))
}

/// Whether a message under the Call-ID `call_id`, arrived on the home at
/// place `home`, names no live leg of `call` on that home: the leg `marked`
/// its call mark names, the one the dialog gate judges it on, is not a live
/// leg of `home`; or legs hold its Call-ID, its dialog's (RFC 3261 §12), and
/// none of them is a live leg of `home`; or no leg holds it and no mark names
/// one.
pub(super) fn is_off_home(
    config: &B2buaConfig,
    call: &Call,
    call_id: &str,
    marked: Option<&str>,
    home: u8,
) -> bool {
    if let Some(leg_id) = marked {
        let leg = call::helpers::find_leg(call, leg_id);
        if !leg.is_some_and(|leg| live_on(config, leg, home)) {
            return true;
        }
    }
    if !legs(call).any(|leg| leg.call_id == call_id) {
        return marked.is_none();
    }
    !live_holder_on_home(config, call, call_id, home)
}

/// Refuse the message `event` carries, resolved by `res` to the resident
/// call `call_ref`, when it names no live leg of that call on the home it
/// arrived on ([`is_off_home`]), the leg its mark names being the one `res`
/// states unless the SIP index found the call; whether it was. A response
/// that answered a client transaction, `matched_client_txn`, is its home's.
/// An initial INVITE on the identity of the resident call, arriving on a
/// home where no live leg holding its Call-ID lives, is refused as an
/// identity in use from that home. A node of one home and a call not
/// resident here are never judged.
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
