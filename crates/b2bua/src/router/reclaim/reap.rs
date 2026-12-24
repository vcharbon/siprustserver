//! The periodic replica-store reap (ADR-0020 X3, ADR-0055 §5, ADR-0047 D8):
//! expired bodies evicted; those of a primary that is gone — departed, or read
//! dead here and not ready — ended here with their CDR ([`ended_body`]); a
//! deferred terminal of any other primary released on the limiter with its CDR
//! counted lost.

use std::sync::Arc;

use call::CallModelState;

use super::super::ended_body::{self, Cause};
use super::super::{dead_verdict, departure, RouterCtx};
use crate::metrics::ReapedReplica;
use crate::store::Enveloped;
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
/// hung turn, so it waits on no call's lock: a body whose lock a turn holds
/// is ended by a task of its own once that turn let the lock go
/// ([`end_after_its_holder`]). Each body is paid in a boxed future of its
/// own, so the pass holds no body across an await, its decode included behind
/// panic boundaries of its own ([`panicked`]), so one that panics costs no
/// other its end.
pub(crate) async fn reap_expired_replicas(ctx: &Arc<RouterCtx>, now_ms: i64) {
    let reaped = ctx.state.reap_replica(now_ms).await;
    for stored in &reaped.expired {
        if let Some(body) = decoded(ctx, stored).await {
            Box::pin(settle_expired(ctx, body, now_ms)).await;
        }
    }
    for stored in &reaped.displaced {
        if let Some(terminal) = decoded(ctx, stored).await.filter(ended_or_ending) {
            Box::pin(evict(ctx, terminal, now_ms)).await;
        }
    }
}

/// The call the evicted body `stored` holds. One that does not decode, or
/// whose decode panics, names no call to release: its CDR is counted lost.
async fn decoded(ctx: &RouterCtx, stored: &[u8]) -> Option<Enveloped> {
    let decoding = async {
        ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Decode(stored));
        ctx.state.decode_body(stored)
    };
    let body = panicked::caught(ctx, "(not decoded)", decoding).await.flatten();
    if body.is_none() {
        ctx.metrics.bump_repl_terminal_lost();
    }
    body
}

/// Settle the expired `body`, a ghost or a deferred terminal, as its primary
/// is gone or may still serve the call ([`reap_expired_replicas`]). A
/// judgement that panics is made once more; a second panic leaves the body
/// alone as one whose primary may serve the call, its CDR counted lost.
async fn settle_expired(ctx: &Arc<RouterCtx>, body: Enveloped, now_ms: i64) {
    let kind = match ended_or_ending(&body) {
        true => ReapedReplica::DeferredTerminal,
        false => ReapedReplica::Ghost,
    };
    let judged = match judge(ctx, &body).await {
        Err(Unjudged) => judge(ctx, &body).await,
        judged => judged,
    };
    match (judged, kind) {
        (Ok(Some(gone)), _) => Box::pin(end(ctx, Reaped { body, kind, gone }, now_ms)).await,
        (_, ReapedReplica::DeferredTerminal) => Box::pin(evict(ctx, body, now_ms)).await,
        (Ok(None), ReapedReplica::Ghost) => {}
        (Err(Unjudged), ReapedReplica::Ghost) => ctx.metrics.bump_repl_terminal_lost(),
    }
}

/// Whether `body` is of a call that ended or is ending.
fn ended_or_ending(body: &Enveloped) -> bool {
    matches!(body.call.state, CallModelState::Terminating | CallModelState::Terminated)
}

/// The judgement of a body's primary panicked.
struct Unjudged;

/// How the primary of `body`'s call is gone ([`primary_gone`]), if it is.
async fn judge(ctx: &RouterCtx, body: &Enveloped) -> Result<Option<Gone>, Unjudged> {
    let call_ref = &body.call.call_ref;
    let judging = async {
        ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Judge(call_ref));
        primary_gone(ctx, call_ref)
    };
    panicked::caught(ctx, call_ref, judging).await.ok_or(Unjudged)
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

/// End `reaped` under its call's lock: at once when the lock is free, else on
/// a task of its own once its holder let it go.
async fn end(ctx: &Arc<RouterCtx>, reaped: Reaped, now_ms: i64) {
    let call_ref = reaped.body.call.call_ref.clone();
    let Some(_guard) = ctx.state.try_lock(&call_ref) else {
        end_after_its_holder(ctx, reaped);
        return;
    };
    Box::pin(end_locked(ctx, &call_ref, reaped, now_ms)).await;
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
        None => panicked::release(ctx, call_ref, &body.call, now_ms).await,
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

/// End `reaped` on a task of its own, under its call's lock once the turn
/// holding it let it go ([`end_locked`]). The body was evicted, so this task
/// is all that is left to end it. The dispatcher tracks it before it starts,
/// so a crash of the node stops it with the call work it runs, however close
/// the crash.
fn end_after_its_holder(ctx: &Arc<RouterCtx>, reaped: Reaped) {
    let task_ctx = ctx.clone();
    let (tracked, start) = tokio::sync::oneshot::channel::<()>();
    let task = observe::spawn_keeping_node(async move {
        if start.await.is_err() {
            return;
        }
        let ctx = &task_ctx;
        let call_ref = reaped.body.call.call_ref.clone();
        let _guard = ctx.state.lock(&call_ref).await;
        end_locked(ctx, &call_ref, reaped, ctx.clock.now_ms()).await;
    });
    ctx.dispatcher.track(task.abort_handle());
    let _ = tracked.send(());
}

pub(super) mod panicked;
#[cfg(test)]
mod panicked_entry_tests;
#[cfg(test)]
mod panicked_judgement_tests;
#[cfg(test)]
mod panicked_tests;
#[cfg(test)]
mod tests;
