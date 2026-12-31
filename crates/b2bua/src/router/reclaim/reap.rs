//! The periodic replica-store reap (ADR-0020 X3, ADR-0055 §5, ADR-0047 D8):
//! expired bodies evicted; those of a primary that is gone — departed, or read
//! dead here and not ready — ended here with their CDR ([`ended_body`]); a
//! deferred terminal of any other primary released on the limiter with its CDR
//! counted lost.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use call::CallModelState;
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::sync::Semaphore;

use super::super::ended_body::{self, Cause};
use super::super::{dead_verdict, departure, RouterCtx};
use crate::metrics::ReapedReplica;
use crate::store::{CallGuard, Enveloped};
use crate::turn_probe::SharedStep;

/// Periodic replica-store maintenance: `reap_replica` evicts every expired
/// body, and this pass settles each: the **ghosts** (calls no node ended) and the
/// **deferred terminals** (calls a node ended and deferred to a primary that
/// never reconciled them inside the TTL = `reboot_budget`), whichever
/// partition holds the body (a replica its primary flushed, or a takeover
/// copy's own terminal). An expired body is returned by one pass only, and no
/// read evicts it before this pass sees it.
///
/// The body of a primary that is gone ([`primary_gone`]) has no other node to
/// end it: this node does, off the wire, nothing sent, its CDR written. A
/// ghost has its legs forced terminal and its CDR appended, the call's only
/// one (ADR-0055 §5); a deferred terminal is discharged as the departure sweep
/// discharges one (ADR-0047 D8). A ghost of any other primary is evicted
/// silently: that primary may still hold the call. A deferred terminal of any other
/// primary ([`evict`]) frees its limiter key and its memory, its **CDR lost**,
/// and so does a displaced one, whatever its primary: its ref names the call
/// that replaced it, which a discharge would end.
/// A release this pass sends for a call another node already released frees
/// nothing: the release is keyed by the call. Spawned as a paced task by
/// `b2bua_core`.
///
/// The pass shares its task with the call reaper's sweep, whose aborts free a
/// hung turn, so it waits on no call: it judges each body and evicts, and the
/// bodies this node ends, which wait on their call's lock and on their write's
/// replication, are settled by one task beside it ([`end_off_the_sweep`]). Each
/// body is judged and paid in a boxed future of its own, behind panic
/// boundaries of its own, its decode included ([`panicked`]), so one that
/// panics costs no other its end.
pub(crate) async fn reap_expired_replicas(ctx: &Arc<RouterCtx>, now_ms: i64) {
    let reaped = ctx.state.reap_replica(now_ms).await;
    let mut gone = Vec::new();
    for stored in reaped.expired {
        let Some(body) = decoded(ctx, &stored).await else { continue };
        let call_ref = body.call.call_ref.clone();
        if Box::pin(ended_here(ctx, body, now_ms)).await.is_some() {
            gone.push(Expired { call_ref, stored });
        }
    }
    end_off_the_sweep(ctx, gone);
    for stored in &reaped.displaced {
        if let Some(terminal) = decoded(ctx, stored).await.filter(ended_or_ending) {
            Box::pin(evict(ctx, terminal, now_ms)).await;
        }
    }
}

/// The call the evicted body `stored` holds. A decode that panics is made once
/// more; a body that does not decode, or whose decode panics twice, names no
/// call to release: its CDR is counted lost.
async fn decoded(ctx: &RouterCtx, stored: &[u8]) -> Option<Enveloped> {
    let decoding = || {
        ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Decode(stored));
        ctx.state.decode_body(stored)
    };
    let body = panicked::caught_twice(ctx, "(not decoded)", decoding).await.flatten();
    if body.is_none() {
        ctx.metrics.bump_repl_terminal_lost();
    }
    body
}

/// The expired `body`, a ghost or a deferred terminal, when its primary is
/// gone and this node ends it; `None` when that primary may still serve the
/// call ([`reap_expired_replicas`]): the terminal is then evicted. A judgement
/// that panics is made once more; a second panic leaves the body alone as one
/// whose primary may serve the call, its CDR counted lost.
async fn ended_here(ctx: &Arc<RouterCtx>, body: Enveloped, now_ms: i64) -> Option<Reaped> {
    let kind = match ended_or_ending(&body) {
        true => ReapedReplica::DeferredTerminal,
        false => ReapedReplica::Ghost,
    };
    match (judge(ctx, &body).await, kind) {
        (Some(Some(gone)), _) => return Some(Reaped { body, kind, gone }),
        (_, ReapedReplica::DeferredTerminal) => Box::pin(evict(ctx, body, now_ms)).await,
        (Some(None), ReapedReplica::Ghost) => {}
        (None, ReapedReplica::Ghost) => ctx.metrics.bump_repl_terminal_lost(),
    }
    None
}

/// Whether `body` is of a call that ended or is ending.
fn ended_or_ending(body: &Enveloped) -> bool {
    matches!(body.call.state, CallModelState::Terminating | CallModelState::Terminated)
}

/// How the primary of `body`'s call is gone ([`primary_gone`]), if it is;
/// `None` when the judgement panicked twice.
async fn judge(ctx: &RouterCtx, body: &Enveloped) -> Option<Option<Gone>> {
    let call_ref = &body.call.call_ref;
    let judging = || {
        ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Judge(call_ref));
        primary_gone(ctx, call_ref)
    };
    panicked::caught_twice(ctx, call_ref, judging).await
}

/// How a call's primary is gone for the reap.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gone {
    /// It left the membership set.
    Departed,
    /// A member read dead here ([`dead_verdict::primary_read_dead`]) whose
    /// endpoint reads not ready.
    ReadDeadNotReady,
}

/// How `call_ref`'s primary is gone, if it is: departed, or read dead here
/// ([`dead_verdict::primary_read_dead`]) and reading not ready
/// ([`departure::primary_not_ready`]). A primary heard since its verdict, or
/// reading ready, may still serve the call, so a primary cut from this node
/// alone is never taken for gone; nor is one bound anew, whose replacement
/// may have reclaimed the call.
fn primary_gone(ctx: &RouterCtx, call_ref: &str) -> Option<Gone> {
    if departure::primary_departed(ctx, call_ref) {
        Some(Gone::Departed)
    } else if departure::primary_not_ready(ctx, call_ref)
        && dead_verdict::primary_read_dead(ctx, call_ref)
    {
        Some(Gone::ReadDeadNotReady)
    } else {
        None
    }
}

/// An expired body of a primary that is gone.
struct Reaped {
    body: Enveloped,
    kind: ReapedReplica,
    gone: Gone,
}

/// The endings of one pass that run at a time.
const ENDINGS: usize = 16;

/// An evicted body this node is to end, as it was stored: decoded again as it
/// is ended, so a pass that evicts many holds few decoded at a time.
struct Expired {
    call_ref: String,
    stored: Arc<[u8]>,
}

/// A task of the reap ending calls, counted in
/// [`RouterCtx::replica_endings`] while it stands.
struct Ending(Arc<RouterCtx>);

impl Ending {
    fn new(ctx: &Arc<RouterCtx>) -> Self {
        ctx.replica_endings.fetch_add(1, Ordering::SeqCst);
        Self(ctx.clone())
    }
}

impl Drop for Ending {
    fn drop(&mut self) {
        self.0.replica_endings.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Settle the bodies `gone` on one task beside the sweep, each as
/// [`settle`] does, all polled together: a call's lock is handed to the first
/// that waits for it, polled or not, so a wait left unpolled would hold a live
/// call's next turn. The bodies were evicted, so this task is all that is left
/// to end them. The dispatcher tracks it before it starts, so a crash of the
/// node stops it with the call work it runs, however close the crash; a drain
/// waits for it, within its ceiling.
fn end_off_the_sweep(ctx: &Arc<RouterCtx>, gone: Vec<Expired>) {
    if gone.is_empty() {
        return;
    }
    let ending = Ending::new(ctx);
    let (tracked, start) = tokio::sync::oneshot::channel::<()>();
    let task = observe::spawn_keeping_node(shared_loop::run(async move {
        if start.await.is_err() {
            return;
        }
        let slots = Semaphore::const_new(ENDINGS);
        let settling = gone.into_iter().map(|expired| settle(&ending.0, &slots, expired));
        let mut settling: FuturesUnordered<_> = settling.collect();
        while settling.next().await.is_some() {}
    }));
    ctx.dispatcher.track(task.abort_handle());
    let _ = tracked.send(());
}

/// Settle `expired` once the turn that holds its call's lock lets it go: at
/// once while a copy of the call is live here, whose next turn waits for the
/// lock, else at one of the `slots`. No slot is waited for with the lock held,
/// nor the lock with a slot held: a call's own messages wait for no ending of
/// another, and no ending waits for another call's turn.
async fn settle(ctx: &Arc<RouterCtx>, slots: &Semaphore, expired: Expired) {
    loop {
        let guard = ctx.state.lock(&expired.call_ref).await;
        if ctx.state.contains(&expired.call_ref) {
            return Box::pin(end(ctx, guard, expired)).await;
        }
        drop(guard);
        let _slot = slots.acquire().await;
        if let Some(guard) = ctx.state.try_lock(&expired.call_ref) {
            return Box::pin(end(ctx, guard, expired)).await;
        }
    }
}

/// End `expired` under its call's lock, `_guard`, its primary judged again:
/// one that came back since the pass judged it may serve the call.
async fn end(ctx: &Arc<RouterCtx>, _guard: CallGuard, expired: Expired) {
    let Some(body) = decoded(ctx, &expired.stored).await else { return };
    let now_ms = ctx.clock.now_ms();
    if let Some(reaped) = ended_here(ctx, body, now_ms).await {
        end_locked(ctx, &expired.call_ref, reaped, now_ms).await;
    }
}

/// End `reaped`, its call's lock held, unless a copy of the call is live here:
/// a ghost is left to that copy; a deferred terminal is evicted
/// ([`evict`]), its ended call not the one the copy serves. A discharge of a
/// primary read dead and not ready is counted by kind. A discharge that
/// panics is released ([`panicked::release`]).
async fn end_locked(ctx: &Arc<RouterCtx>, call_ref: &str, reaped: Reaped, now_ms: i64) {
    let Reaped { body, kind, gone } = reaped;
    if ctx.state.contains(call_ref) {
        if kind == ReapedReplica::DeferredTerminal {
            Box::pin(evict(ctx, body, now_ms)).await;
        }
        return;
    }
    let cause = match kind {
        ReapedReplica::Ghost => Cause::Ghost,
        ReapedReplica::DeferredTerminal => Cause::Unclaimed,
    };
    let paying = async {
        ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Reap(call_ref));
        ended_body::pay(ctx, call_ref, cause, body.clone(), now_ms).await
    };
    match panicked::caught(ctx, call_ref, paying).await {
        Some(paid) if paid.discharged && gone == Gone::ReadDeadNotReady => {
            ctx.metrics.count_read_dead_reap(kind);
        }
        Some(_) => {}
        None => panicked::release(ctx, &body, now_ms).await,
    }
}

/// Release `terminal`'s limiter key and count its CDR lost: a deferred
/// terminal this node does not discharge. Nothing is discharged, so no lock
/// is taken: the decoded snapshot is all the release needs. One that panics
/// is taken a step at a time ([`panicked::release_evicted`]).
async fn evict(ctx: &Arc<RouterCtx>, terminal: Enveloped, now_ms: i64) {
    let call_ref = &terminal.call.call_ref;
    let paying = async {
        ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Reap(call_ref));
        ended_body::pay(ctx, call_ref, Cause::Evicted, terminal.clone(), now_ms).await;
    };
    if panicked::caught(ctx, call_ref, paying).await.is_none() {
        panicked::release_evicted(ctx, &terminal.call).await;
    }
    ctx.metrics.bump_repl_terminal_lost();
}

#[cfg(test)]
mod held_locks_tests;
#[cfg(test)]
mod off_the_sweep_tests;
mod panicked;
#[cfg(test)]
mod panicked_entry_tests;
#[cfg(test)]
mod panicked_judgement_tests;
#[cfg(test)]
mod panicked_tests;
#[cfg(test)]
mod tests;
