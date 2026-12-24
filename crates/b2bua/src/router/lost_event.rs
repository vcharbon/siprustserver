//! What an event whose intake panicked is owed (ADR-0051 §5). What the
//! transaction layer holds for its turn is released. Then:
//!
//! - a new initial INVITE is answered the bare 503 (ADR-0022): no call is born
//!   of it, and no other node answers it. So is one the judging of which
//!   panicked too, read from the request alone;
//! - any other request is a datagram the network lost: its server transaction
//!   goes with nothing sent, so the peer's next copy is a first arrival. So is
//!   a provisional, and the 2xx of an INVITE, which its UAS repeats until its
//!   ACK (RFC 3261 §13.3.1.4);
//! - a notice of the router's own for the turn that sheds, drops or meets a
//!   copy ([`is_own_notice`]) goes to that turn all the same;
//! - an event nobody sends again (a final its client transaction took, a
//!   timeout, a CANCEL's report, a timer, an answer to a request the node
//!   sent) ends the call whose turn would have taken it ([`taken_by`]), as a
//!   panicked turn does (ADR-0020 X6): the call would wait for ever for what
//!   it states. Two end nothing: a reaper's verdict, since another would
//!   panic as it did and the sweep condemns a call left stale, and the answer
//!   to a limiter refresh, which the call's timer asks again.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use b2bua_core::rule_chain::timer_screen;
use b2bua_sdk::event::CallEvent;
use call::CallModelState;
use futures_util::FutureExt;
use sip_message::{Method, SipMessage, SipRequest, SipResponse};
use sip_txn::ServerTxnKey;

use super::commit::{commit_safepoint, release_untaken};
use super::deferred_parks::DeferredParks;
use super::incarnation_gate::of_another_incarnation;
use super::panicked::{refuse_the_unwritten, Failed};
use super::resolve::{resolve, Resolution};
use super::responses::build_unborn_503;
use super::topology_cookie::foreign_primary;
use super::txn_event::Arrival;
use super::{admit, dropped_on_delete, flush_turn, ingress, quiesced, stand_down, RouterCtx};
use crate::dispatch::HandlerFailure;
use crate::effects::HandlerResult;
use crate::limiter::refresh_batch::RefreshAnswered;
use crate::reaper::REAPER_TOPIC;
use crate::turn_probe::SharedStep;

/// What a lost event is owed ([module doc](self)).
enum Debt {
    /// The bare 503 to the INVITE of the new call on this `callRef`.
    Refusal(String),
    /// The debt is not known: the bare 503 to an initial INVITE, the forget
    /// of any other request's server transaction.
    Unjudged,
    /// The forget of the request's server transaction.
    Forget,
    /// Its own turn, on its call's queue.
    Turn,
    /// The end of the call it names, resolved so.
    End(String, Resolution),
    Nothing,
}

/// Settle `event`, which came with `arrival` amid the deferred `parks` and
/// whose intake panicked before a turn had it. A panic of the settling itself
/// is counted, and what it was paying is paid no further.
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
            Debt::Unjudged
        }
    };
    let paying = async {
        match owed {
            Debt::Refusal(call_ref) => {
                let failed = Failed { call_ref: Some(&call_ref), event: &event, new_call: true };
                refuse_the_unwritten(ctx, failed).await;
            }
            Debt::Unjudged if opens_a_dialog(&event) => refuse_unjudged(ctx, &event).await,
            Debt::Unjudged | Debt::Forget => forget_its_transaction(ctx, &event).await,
            Debt::Turn => _ = ingress::queue_notice(ctx, event),
            Debt::End(call_ref, res) => end_its_call(ctx, event, call_ref, res),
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
    let res = resolve(ctx, event);
    let call_ref = res.call_ref.clone();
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
    if is_own_notice(event) {
        return Debt::Turn;
    }
    match call_ref {
        Some(call_ref) if !comes_again(event) && taken_by(ctx, event, &call_ref, &res) => {
            Debt::End(call_ref, res)
        }
        _ => Debt::Nothing,
    }
}

/// Whether `event` is a notice the router raises itself for the turn that
/// sheds, drops or meets a copy of the call: its loss ends no call, which
/// another node may serve, and nothing raises it again.
fn is_own_notice(event: &CallEvent) -> bool {
    const TOPICS: [&str; 3] = [quiesced::TOPIC, stand_down::TOPIC, dropped_on_delete::TOPIC];
    flush_turn::is_notice(event)
        || matches!(event, CallEvent::InternalEvent { topic, .. } if TOPICS.contains(&topic.as_str()))
}

/// Whether `event` is raised again, or its call does without it: a reaper's
/// verdict, or the answer to a limiter refresh.
fn comes_again(event: &CallEvent) -> bool {
    matches!(event, CallEvent::InternalEvent { topic, .. }
        if topic == REAPER_TOPIC || topic == RefreshAnswered::TOPIC)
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

/// Whether `event` is an INVITE of no dialog.
fn opens_a_dialog(event: &CallEvent) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Request(req) = message.as_ref() else { return false };
    *req.method() == Method::Invite && req.to().tag().is_none()
}

/// Answer the INVITE `event` the bare 503, whatever call it names.
async fn refuse_unjudged(ctx: &RouterCtx, event: &CallEvent) {
    let CallEvent::Sip { message, src, home, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    let minted = ctx.stateless_tagger.for_request(req);
    let advertised = &ctx.config.minted_final_advertisement;
    let Ok(resp) = build_unborn_503(req, minted, advertised) else { return };
    admit::send(&ctx.txn, resp, req, (*src, *home)).await;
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

/// Whether the turn of the call here on `call_ref` would take `event`,
/// resolved as `res`, as [`process`](super::process) judges it: the event is
/// not of another incarnation, the timer it fires is armed under that
/// generation, and the INVITE a CANCEL's report names is the call's, waiting
/// for its turn or relayed and pending.
fn taken_by(ctx: &RouterCtx, event: &CallEvent, call_ref: &str, res: &Resolution) -> bool {
    let differs = |stamp: &str| ctx.state.is_incarnation(call_ref, stamp) == Some(false);
    if of_another_incarnation(ctx, event, res, differs) {
        return false;
    }
    if let CallEvent::Cancelled { in_dialog: false, invite_cseq: Some(cseq), .. } = event {
        return admit::invite_here(ctx, call_ref, *cseq);
    }
    let Some(call) = ctx.state.resident(call_ref) else { return false };
    match event {
        CallEvent::Cancelled { invite_cseq: Some(cseq), .. } => {
            let legs = std::iter::once(&call.a_leg).chain(&call.b_legs);
            call::helpers::relayed_invite_to_cancel(legs, i64::from(*cseq)).is_some()
        }
        CallEvent::Timer { .. } => {
            let (mut call, now_ms) = (call.as_ref().clone(), ctx.clock.now_ms());
            timer_screen::screen(&mut call, event, now_ms, &mut Default::default()).is_ok()
        }
        _ => true,
    }
}

/// End `call_ref` as a turn that panicked on `event`, resolved as `res`, does,
/// if its turn would still take the event once the lock is held: the record
/// takes what the transaction layer made true of the event, then the reaper
/// hears, behind the turn of an INVITE still waiting. On a task of its own,
/// which shutdown aborts: a turn may hold the call's lock, and the router loop
/// waits on none.
fn end_its_call(ctx: &Arc<RouterCtx>, event: CallEvent, call_ref: String, res: Resolution) {
    let task_ctx = ctx.clone();
    let (tracked, start) = tokio::sync::oneshot::channel::<()>();
    let task = observe::spawn_keeping_node(async move {
        if start.await.is_err() {
            return;
        }
        let ctx = &task_ctx;
        let _guard = ctx.state.lock(&call_ref).await;
        if !taken_by(ctx, &event, &call_ref, &res) {
            return;
        }
        let writing = AssertUnwindSafe(write_the_loss(ctx, &call_ref, &event));
        if writing.catch_unwind().await.is_err() {
            panicked_too(ctx);
        }
        ctx.reaper.report(&call_ref, HandlerFailure::Panicked);
    });
    ctx.dispatcher.track(task.abort_handle());
    let _ = tracked.send(());
}

/// Write on the live record of `call_ref`, its lock held, what the transaction
/// layer made true of `event` ([`tripped_event`](super::tripped_event)), and
/// that the call owes the release of its limiter key: the event may be the
/// answer to its admit.
async fn write_the_loss(ctx: &Arc<RouterCtx>, call_ref: &str, event: &CallEvent) {
    let Some(safepoint) = ctx.state.peek(call_ref) else { return };
    if safepoint.state == CallModelState::Terminated {
        return;
    }
    let now_ms = ctx.clock.now_ms();
    let mut settled = HandlerResult::new(safepoint.clone());
    settled.call.limiter.owe_release();
    super::tripped_event::settle(&mut settled, event, now_ms);
    if settled.call != safepoint {
        let label = &"the safepoint of a call whose event was lost";
        commit_safepoint(ctx, call_ref, settled, now_ms, label).await;
    }
}

#[cfg(test)]
mod admitted_tests;
#[cfg(test)]
mod notices_tests;
#[cfg(test)]
mod stale_tests;
#[cfg(test)]
mod tests;
