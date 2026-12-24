//! What an event whose intake panicked is owed (ADR-0051 §5). What the
//! transaction layer holds for its turn is released. Then:
//!
//! - a new initial INVITE is answered the bare 503 (ADR-0022): no call is born
//!   of it, and no other node answers it;
//! - any other request is a datagram the network lost: its server transaction
//!   goes with nothing sent, so the peer's next copy is a first arrival. So is
//!   a provisional, and the 2xx of an INVITE, which its UAS repeats until its
//!   ACK (RFC 3261 §13.3.1.4);
//! - an event nobody sends again (a final its client transaction took, a
//!   timeout, a CANCEL's report, a timer, an event the node raised) ends the
//!   call it names, when one is here or on its way, as a panicked turn does
//!   (ADR-0020 X6): the call would wait for ever for what it states. A
//!   reaper's verdict alone ends nothing: another would panic as it did, and
//!   the sweep condemns a call left stale.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use futures_util::FutureExt;
use sip_message::{Method, SipMessage, SipRequest, SipResponse};
use sip_txn::ServerTxnKey;

use super::commit::release_untaken;
use super::deferred_parks::DeferredParks;
use super::panicked::{refuse_the_unwritten, settle_and_resume, Failed};
use super::resolve::resolve;
use super::topology_cookie::foreign_primary;
use super::txn_event::Arrival;
use super::{admit, RouterCtx};
use crate::dispatch::HandlerFailure;
use crate::reaper::REAPER_TOPIC;
use crate::turn_probe::SharedStep;

/// What a lost event is owed ([module doc](self)).
enum Debt {
    /// The bare 503 to the INVITE of the new call on this `callRef`.
    Refusal(String),
    /// The forget of the request's server transaction.
    Forget,
    /// The end of the call it names.
    End(String),
    Nothing,
}

/// Settle `event`, which came with `arrival` amid the deferred `parks` and
/// whose intake panicked before a turn had it. A panic of the settling itself
/// is counted: one that leaves the debt unknown leaves a request to its peer's
/// next copy, any other settles nothing more.
pub(super) async fn settle(
    ctx: &Arc<RouterCtx>,
    event: CallEvent,
    arrival: Arrival,
    parks: Option<&DeferredParks>,
) {
    let judging = async {
        release_untaken(ctx, &event).await;
        debt(ctx, &event, arrival, parks)
    };
    let owed = match AssertUnwindSafe(judging).catch_unwind().await {
        Ok(owed) => owed,
        Err(_) => {
            panicked_too(ctx);
            Debt::Forget
        }
    };
    let paying = async {
        match owed {
            Debt::Refusal(call_ref) => {
                let failed = Failed { call_ref: Some(&call_ref), event: &event, new_call: true };
                refuse_the_unwritten(ctx, failed).await;
            }
            Debt::Forget => forget_its_transaction(ctx, &event).await,
            Debt::End(call_ref) => end_its_call(ctx, event, call_ref),
            Debt::Nothing => {}
        }
    };
    if AssertUnwindSafe(paying).catch_unwind().await.is_err() {
        panicked_too(ctx);
    }
}

fn panicked_too(ctx: &RouterCtx) {
    ctx.metrics.bump_handler_panic();
    tracing::error!("settling an event whose intake panicked panicked too");
}

fn debt(
    ctx: &RouterCtx,
    event: &CallEvent,
    arrival: Arrival,
    parks: Option<&DeferredParks>,
) -> Debt {
    ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Lost(event));
    let call_ref = resolve(ctx, event).call_ref;
    tracing::error!(call_ref, "the intake of an event panicked: the event is lost");
    if let CallEvent::Sip { message, .. } = event {
        match message.as_ref() {
            SipMessage::Request(req) => {
                return match call_ref {
                    Some(call_ref) if opens_a_call(ctx, &call_ref, req, parks) => {
                        Debt::Refusal(call_ref)
                    }
                    _ => Debt::Forget,
                }
            }
            SipMessage::Response(resp) if is_repeated(resp, arrival) => return Debt::Nothing,
            SipMessage::Response(_) => {}
        }
    }
    let verdict = matches!(event, CallEvent::InternalEvent { topic, .. } if topic == REAPER_TOPIC);
    match call_ref {
        Some(call_ref) if !verdict && awaits(ctx, event, &call_ref) => Debt::End(call_ref),
        _ => Debt::Nothing,
    }
}

/// Whether `req`, resolved to `call_ref`, is a new call's initial INVITE: a
/// copy of the INVITE of a call here, of a deferred park or of another
/// worker's call is not.
fn opens_a_call(
    ctx: &RouterCtx,
    call_ref: &str,
    req: &SipRequest,
    parks: Option<&DeferredParks>,
) -> bool {
    *req.method() == Method::Invite
        && req.to().tag().is_none()
        && !admit::is_copy(ctx, call_ref, req)
        && !parks.is_some_and(|parks| parks.copies(req))
        && foreign_primary(req, &ctx.config.self_ordinal).is_none()
}

/// Forget the server transaction of the request `event` while it has sent no
/// final, so the request's next copy is taken in as a first arrival.
async fn forget_its_transaction(ctx: &RouterCtx, event: &CallEvent) {
    let CallEvent::Sip { message, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    if let Some(key) = ServerTxnKey::of(req) {
        let _ = ctx.txn.relinquish_unanswered_server(key).await;
    }
}

/// Whether the peer sends `resp` again, or the call does without it: any
/// response but the final a client transaction took, an INVITE's 2xx apart.
fn is_repeated(resp: &SipResponse, arrival: Arrival) -> bool {
    let accepts_an_invite = *resp.cseq().method() == Method::Invite && resp.status() < 300;
    !arrival.matched_client_txn || resp.status() < 200 || accepts_an_invite
}

/// Whether `call_ref` is a call here for `event` to end: resident, or its
/// cancelled INVITE admitted and still waiting for its turn, which the verdict
/// queues behind.
fn awaits(ctx: &RouterCtx, event: &CallEvent, call_ref: &str) -> bool {
    let unborn = match event {
        CallEvent::Cancelled { invite_cseq: Some(cseq), .. } => ctx.unborn.holds(call_ref, *cseq),
        _ => false,
    };
    unborn || ctx.state.contains(call_ref)
}

/// End `call_ref` as a turn that panicked on `event` does: the record takes
/// what the transaction layer made true of it ([`settle_and_resume`]), then
/// the reaper hears. On a task of its own, which shutdown aborts: a turn may
/// hold the call's lock, and the router loop waits on none.
fn end_its_call(ctx: &Arc<RouterCtx>, event: CallEvent, call_ref: String) {
    let task_ctx = ctx.clone();
    let (tracked, start) = tokio::sync::oneshot::channel::<()>();
    let task = observe::spawn_keeping_node(async move {
        if start.await.is_err() {
            return;
        }
        let ctx = &task_ctx;
        let failed = Failed { call_ref: Some(&call_ref), event: &event, new_call: false };
        let settled = settle_and_resume(ctx, failed, Box::new("a lost event"));
        let _ = AssertUnwindSafe(settled).catch_unwind().await;
        if awaits(ctx, &event, &call_ref) {
            ctx.reaper.report(&call_ref, HandlerFailure::Panicked);
        }
    });
    ctx.dispatcher.track(task.abort_handle());
    let _ = tracked.send(());
}

#[cfg(test)]
mod admitted_tests;
#[cfg(test)]
mod notices_tests;
#[cfg(test)]
mod stale_tests;
#[cfg(test)]
mod tests;
