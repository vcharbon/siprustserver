//! A message naming no leg of its call on the home it arrived on (ADR-0080 §4), or none with the
//! authenticated peer that sent it (ADR-0087): on a node of several homes, an in-dialog request
//! whose leg lives on another home, or whose call mark names no leg of the call, acts on nothing of
//! its call, and neither does such a response no client transaction of its arrival home owns, nor a
//! new INVITE on the call's identity that no leg on its arrival home holds. Where peers are
//! authenticated the same goes for what comes from another peer than the leg's, the report of its
//! CANCEL included, and a leg that names no peer is nobody's. Where they are not and the host tells
//! trust zones apart, a zone stands for a peer, and until its callee is heard a leg dialled takes
//! the answers to its own requests alone ([`dialled_peer`](super::dialled_peer)). A
//! leg lives on its home, and on those of its realm, and with its peer whatever its state. Each is
//! judged at ingress, against the call here or the INVITE that waits to open it, before the router
//! stamps its call, counts it toward a cap or attributes its transaction: a request answered 481
//! from the home it reached (RFC 3261 §12.2.2), the new INVITE 500 as an identity in use, an ACK
//! and a response dropped, and counted. A new INVITE that queued before its identity's call was
//! resident is judged again by its own turn, first.

use std::sync::Arc;

use call::{Call, Leg};
use sip_message::{Method, SipMessage, SipRequest};
use sip_net::stream::PeerName;
use sip_txn::HomeId;

use super::initial_turn::refuse_identity_in_use;
use super::reply_to::reply_to;
use super::resolve::Resolution;
use super::responses::build_481;
use super::sender::Sender;
use super::RouterCtx;
use crate::config::B2buaConfig;
use b2bua_sdk::event::CallEvent;

/// Every leg of `call`, the caller's first.
fn legs(call: &Call) -> impl Iterator<Item = &Leg> {
    std::iter::once(&call.a_leg).chain(&call.b_legs)
}

/// Whether `leg` lives on the home at place `home` under `config`, or on one of its realm.
fn lives_on(config: &B2buaConfig, leg: &Leg, home: u8) -> bool {
    config.is_of_the_realm(leg.home.as_deref(), home)
}

/// Where a message comes from: the place of the home it arrived on, and who sent it.
pub(super) type Whence<'a> = (u8, Sender<'a>);

/// Whether a leg of `call` holding the Call-ID `call_id` is with `sender`.
pub(super) fn holds_with(call: &Call, call_id: &str, sender: Sender<'_>) -> bool {
    legs(call).any(|leg| leg.call_id == call_id && sender.is_of(leg))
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
    names_no_leg(call, call_id, marked, |leg| lives_on(config, leg, home))
}

/// [`is_off_home`] for the legs a message `is_of` alone.
fn names_no_leg(
    call: &Call,
    call_id: &str,
    marked: Option<&str>,
    is_of: impl Fn(&Leg) -> bool,
) -> bool {
    if let Some(leg_id) = marked {
        if !call::helpers::find_leg(call, leg_id).is_some_and(&is_of) {
            return true;
        }
    }
    if !legs(call).any(|leg| leg.call_id == call_id) {
        return marked.is_none();
    }
    !legs(call).any(|leg| leg.call_id == call_id && is_of(leg))
}

/// What a message judged here is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wrote {
    Request,
    /// A response no client transaction took.
    Answer,
}

/// Whether what was `wrote` under the Call-ID `call_id` names no leg of `call` with who
/// sent it, its authenticated peer or its trust zone, on the home it arrived on, as
/// [`is_off_home`] judges homes. Never where neither it nor a leg names either.
fn is_of_another_peer(
    config: &B2buaConfig,
    call: &Call,
    call_id: &str,
    (wrote, marked): (Wrote, Option<&str>),
    (home, sender): Whence<'_>,
) -> bool {
    if sender.is_unknown() && legs(call).all(|leg| leg.with().is_none()) {
        return false;
    }
    let is_with = |leg: &Leg| match wrote {
        Wrote::Request => sender.is_of(leg),
        Wrote::Answer => sender.may_answer_on(leg),
    };
    let is_of = |leg: &Leg| is_with(leg) && lives_on(config, leg, home);
    names_no_leg(call, call_id, marked, is_of)
}

/// Why a message is of no leg of its call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stray {
    OffHome,
    OfAnotherPeer,
}

/// Why what was `wrote` under the Call-ID `call_id` and comes from `whence` is of no
/// leg of `call`, the leg `marked` its call mark names; `None` when it is of one.
fn stray(
    config: &B2buaConfig,
    call: &Call,
    call_id: &str,
    (wrote, marked): (Wrote, Option<&str>),
    whence: Whence<'_>,
) -> Option<Stray> {
    if config.home_count() > 1 && is_off_home(config, call, call_id, marked, whence.0) {
        return Some(Stray::OffHome);
    }
    is_of_another_peer(config, call, call_id, (wrote, marked), whence)
        .then_some(Stray::OfAnotherPeer)
}

/// What a message on a call's identity falls on here.
enum Here {
    /// The call, resident.
    Call(Arc<Call>),
    /// The INVITE of another peer, admitted, its call not born yet.
    OfAnother,
    /// Neither: a call not restored yet is judged by its turn.
    Nothing,
}

/// What a message that comes from `whence` falls on under `call_ref`. What waits is
/// read first: a call is resident before its INVITE waits no more, so it is one of
/// both at any instant.
fn here(ctx: &RouterCtx, call_ref: &str, (_, sender): Whence<'_>) -> Here {
    let is_of_another = ctx.unborn.holds_of_another(call_ref, sender.name());
    match ctx.state.resident(call_ref) {
        Some(call) => Here::Call(call),
        None if is_of_another => Here::OfAnother,
        None => Here::Nothing,
    }
}

/// Whether `req`, an initial INVITE that comes from `whence`, falls on the
/// identity of the resident call `call_ref` from another home or another peer: no
/// leg of that call holding its Call-ID lives there ([`stray`]); or on that of a
/// call another peer's INVITE waits to open. Such an INVITE is refused as an
/// identity in use from its arrival home, bare: no rewrite point is handed the
/// call for it, and nothing of the call is touched. The `callRef` of an
/// authenticated caller's call is its own: only homes with none meet here.
pub(super) fn falls_on_a_call_of_others(
    ctx: &RouterCtx,
    call_ref: &str,
    req: &SipRequest,
    whence: Whence<'_>,
) -> bool {
    let call_id = req.call_id().as_str();
    match here(ctx, call_ref, whence) {
        Here::OfAnother => true,
        Here::Call(call) => {
            stray(&ctx.config, &call, call_id, (Wrote::Request, None), whence).is_some()
        }
        Here::Nothing => false,
    }
}

/// Refuse the message `event` carries, resolved by `res` to the resident
/// call `call_ref`, or to one its INVITE waits to open, when it names no leg of
/// that call where it comes from ([`stray`]), the leg its mark names being the
/// one `res` states unless the SIP index found the call; whether it was. A
/// response that answered a client transaction, `matched_client_txn`, is its home's and its
/// peer's. An initial INVITE is judged by [`falls_on_a_call_of_others`]. The
/// report of a CANCEL another peer sent ends here, what the layer holds of its
/// answers released. A call not resident here is judged by its turn
/// ([`refused_in_turn`]).
pub(super) async fn refused(
    ctx: &RouterCtx,
    (event, matched_client_txn): (&CallEvent, bool),
    res: &Resolution,
    call_ref: &str,
) -> bool {
    let sender = Sender::of_event(event);
    if let CallEvent::Cancelled { call_id, home, .. } = event {
        return refused_cancel(ctx, event, call_ref, call_id, (*home, sender)).await;
    }
    let CallEvent::Sip { message, src, home, .. } = event else { return false };
    let whence = (*home, sender);
    if res.initial_invite {
        let SipMessage::Request(req) = message.as_ref() else { return false };
        if !falls_on_a_call_of_others(ctx, call_ref, req, whence) {
            return false;
        }
        let mut ids = ctx.id_gen.turn();
        refuse_identity_in_use(ctx, None, req, (*src, *home), &mut ids).await;
        return true;
    }
    let here = here(ctx, call_ref, whence);
    let judge = |call_id: &str, said: (Wrote, Option<&str>)| match &here {
        Here::Call(call) => stray(&ctx.config, call, call_id, said, whence),
        Here::OfAnother => Some(Stray::OfAnotherPeer),
        Here::Nothing => None,
    };
    end_stray(ctx, (event, matched_client_txn), res, judge).await
}

/// [`refused`] by the turn that runs on `call`, for what no resident call could
/// tell as `event` arrived: the call was not born or not restored yet. Peers alone
/// are judged so. The report of a CANCEL refused here is the turn's to release.
pub(super) async fn refused_in_turn(
    ctx: &RouterCtx,
    (event, matched_client_txn): (&CallEvent, bool),
    res: &Resolution,
    call: &Call,
) -> bool {
    let (CallEvent::Sip { home, .. } | CallEvent::Cancelled { home, .. }) = event else {
        return false;
    };
    let whence = (*home, Sender::of_event(event));
    let judge = |call_id: &str, said: (Wrote, Option<&str>)| {
        is_of_another_peer(&ctx.config, call, call_id, said, whence).then_some(Stray::OfAnotherPeer)
    };
    if let CallEvent::Cancelled { call_id, .. } = event {
        let refused = judge(call_id, (Wrote::Request, None)).is_some();
        if refused {
            count_request_of_another(ctx, event);
        }
        return refused;
    }
    Box::pin(end_stray(ctx, (event, matched_client_txn), res, judge)).await
}

/// End the message `event` carries, resolved by `res`, when `judge`, handed its
/// Call-ID, what it is and the leg its call mark names, tells that it is of no leg of its
/// call; whether it did. A request is answered 481, an ACK and a response dropped.
async fn end_stray(
    ctx: &RouterCtx,
    (event, matched_client_txn): (&CallEvent, bool),
    res: &Resolution,
    judge: impl Fn(&str, (Wrote, Option<&str>)) -> Option<Stray>,
) -> bool {
    let CallEvent::Sip { message, src, home, .. } = event else { return false };
    let marked = res.indexed.is_none().then_some(res.source_leg_id.as_str());
    let req = match message.as_ref() {
        SipMessage::Request(req) => req,
        SipMessage::Response(_) if matched_client_txn => return false,
        SipMessage::Response(resp) => {
            match judge(resp.call_id().as_str(), (Wrote::Answer, marked)) {
                None => return false,
                Some(Stray::OffHome) => ctx.metrics.bump_wrong_home_response(),
                Some(Stray::OfAnotherPeer) => count_answer_of_another(ctx, event),
            }
            return true;
        }
    };
    match judge(req.call_id().as_str(), (Wrote::Request, marked)) {
        None => return false,
        Some(Stray::OffHome) => ctx.metrics.bump_wrong_home_request(),
        Some(Stray::OfAnotherPeer) => count_request_of_another(ctx, event),
    }
    if req.method() != Method::Ack {
        answer_481(ctx, req, (*src, *home)).await;
    }
    true
}

/// End here the report `event` of a CANCEL under the Call-ID `call_id` that comes
/// from `whence`, when the call `call_ref` has no leg with that peer: the
/// INVITE it cancels is that peer's own, refused as an identity in use.
async fn refused_cancel(
    ctx: &RouterCtx,
    event: &CallEvent,
    call_ref: &str,
    call_id: &str,
    whence: Whence<'_>,
) -> bool {
    let is_of_another = match here(ctx, call_ref, whence) {
        Here::Call(call) => {
            is_of_another_peer(&ctx.config, &call, call_id, (Wrote::Request, None), whence)
        }
        Here::OfAnother => true,
        Here::Nothing => false,
    };
    if !is_of_another {
        return false;
    }
    count_request_of_another(ctx, event);
    super::commit::release_untaken(ctx, event).await;
    true
}

fn count_request_of_another(ctx: &RouterCtx, event: &CallEvent) {
    ctx.metrics.bump_another_peer_request();
    count_stray(ctx, event);
}

/// Counts the response `event` carries, dropped as another peer's.
pub(super) fn count_answer_of_another(ctx: &RouterCtx, event: &CallEvent) {
    ctx.metrics.bump_another_peer_response();
    count_stray(ctx, event);
}

/// Counts what `event` carries among the messages its sender sent for the calls of
/// another peer.
fn count_stray(ctx: &RouterCtx, event: &CallEvent) {
    let (CallEvent::Sip { peer, .. } | CallEvent::Cancelled { peer, .. }) = event else { return };
    let peer = peer.as_deref().and_then(|name| PeerName::new(name).ok());
    ctx.metrics.traffic().of(peer.as_ref()).strayed();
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
