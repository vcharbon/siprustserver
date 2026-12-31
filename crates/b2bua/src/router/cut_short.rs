//! The release of a resident call from its record alone, with no rule and no
//! shared ending (ADR-0020 X6). Of one whose record reads ended: the turn that
//! ended it wrote the record and was cut short, by a panic or an abort, before
//! it released the call. No rule ends an ended call again, so what that turn
//! still owed is done here: the final the caller may not have been sent, the
//! release of the limiter key and of the relay session, the delete and the
//! teardown. Its CDR was written ahead of the record. And of one the reaper's
//! two verdicts both failed to end, live or ended, whatever panics on it. The
//! verdict a panic drew on a live call also starts here, with the final that
//! call's record states ([`answer_ahead_of_the_verdict`]). A stored call no
//! copy of which is served here is released from its body ([`stored`]).

use std::sync::Arc;

use call::{Call, CallModelState};

use super::commit::Steps;
use super::departure::primary_departed;
use super::release::{release_call, ReleaseKind};
use super::responses::build_unborn_503;
use super::{admit, owed_final, RouterCtx};
use crate::reaper::discharge_result;
use crate::rules::relay::rebuild_a_leg_invite;
use crate::store::TurnGuard;

pub(super) mod stored;

/// Release `call_ref` when its resident record reads ended; `false` when it
/// is live, or not resident. The caller holds the per-call lock, so the turn
/// that ended the call is over.
pub(super) async fn release_if_ended(ctx: &Arc<RouterCtx>, guard: &TurnGuard) -> bool {
    let call_ref = guard.call_ref();
    let Some(call) = ctx.state.peek(call_ref) else { return false };
    if call.state != CallModelState::Terminated {
        return false;
    }
    tracing::error!(%call_ref, "the turn that ended the call was cut short: released");
    owed_final::deliver(ctx, &call).await;
    release_ended(ctx, guard, &call).await;
    true
}

/// Release `call_ref`, whose resident record `call` reads ended: its limiter
/// key, its relay session and the call, deleted at its backup too; a takeover
/// copy whose primary lives leaves here only, its primary owing the rest.
pub(super) async fn release_ended(ctx: &Arc<RouterCtx>, guard: &TurnGuard, call: &Call) {
    let call_ref = guard.call_ref();
    if leaves_here_only(ctx, call_ref) {
        release_call(ctx, guard, ReleaseKind::SelfRelease { ended: true }).await;
        return;
    }
    ctx.limiter.release(call.limiter.key());
    crate::anchor::release_owed(ctx, call);
    ctx.state.log_delete(guard);
    release_call(ctx, guard, ReleaseKind::Terminated).await;
}

/// Whether `call_ref` is a takeover copy whose primary has not departed: its
/// primary owes its CDR, its keys and its delete.
fn leaves_here_only(ctx: &RouterCtx, call_ref: &str) -> bool {
    ctx.state.is_takeover(call_ref) && !primary_departed(ctx, call_ref)
}

/// Run, each a step of `steps`, the releases the record `call` of the ended
/// `call_ref` owes, unless its primary owes them: its limiter key's and its
/// relay session's. One that left already leaves again, to no effect.
pub(super) async fn release_owed(ctx: &RouterCtx, call_ref: &str, call: &Call, steps: &mut Steps) {
    if !leaves_here_only(ctx, call_ref) {
        release_held(ctx, call, steps).await;
    }
}

/// Run, each a step of `steps`, the release of `call`'s limiter key and of its
/// relay session.
pub(super) async fn release_held(ctx: &RouterCtx, call: &Call, steps: &mut Steps) {
    steps.run(async { ctx.limiter.release(call.limiter.key()) }).await;
    steps.run(async { crate::anchor::release_owed(ctx, call) }).await;
}

/// Send again, a step of `steps`, the non-2xx the record `call` of `call_ref`
/// states to the caller's initial INVITE ([`owed_final::deliver`]). A live
/// takeover copy whose primary has not departed leaves it to that primary.
pub(super) async fn send_stated_final(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    call: &Call,
    steps: &mut Steps,
) {
    let live = call.state != CallModelState::Terminated;
    if !(live && leaves_here_only(ctx, call_ref)) {
        steps.run(owed_final::deliver(ctx, call)).await;
    }
}

/// Send the caller of the live `call_ref` the final its record states ahead of
/// the verdict a panicked turn drew: that turn may have panicked behind its
/// write with the final unsent, and no rule answers her twice. The verdict
/// goes on past a panic here, which strikes nothing. The caller holds the
/// per-call lock.
pub(super) async fn answer_ahead_of_the_verdict(ctx: &Arc<RouterCtx>, call_ref: &str) {
    let Some(call) = ctx.state.peek(call_ref) else { return };
    let mut steps = Steps::default();
    send_stated_final(ctx, call_ref, &call, &mut steps).await;
    steps.close(ctx, call_ref, "the caller's final ahead of a verdict");
}

/// Release `call_ref`, which neither the rules nor the shared ending could
/// end, at `now_ms`: its CDR when none is written, her 503 for a caller whose
/// INVITE has no final, the final its record states otherwise, the releases it
/// owes, its delete and its runtime state, each a step whatever panicked
/// before it. A takeover copy whose primary has not departed leaves here only:
/// a live one with its transactions relinquished, nothing sent, the call being
/// its primary's. The caller holds the per-call lock; the panics of its steps
/// strike nothing.
pub(super) async fn release_from_record(ctx: &Arc<RouterCtx>, guard: &TurnGuard, now_ms: i64) {
    let call_ref = guard.call_ref();
    let Some(call) = ctx.state.peek(call_ref) else { return };
    tracing::error!(%call_ref, "no verdict could end the call: released from its record");
    let mut steps = Steps::default();
    let live = call.state != CallModelState::Terminated;
    let here_only = leaves_here_only(ctx, call_ref);
    if live && !here_only {
        write_cdr(ctx, &call, now_ms, forced, &mut steps).await;
        steps.run(refuse_unanswered(ctx, &call)).await;
    }
    send_stated_final(ctx, call_ref, &call, &mut steps).await;
    release_owed(ctx, call_ref, &call, &mut steps).await;
    if !here_only {
        steps.run(async { ctx.state.log_delete(guard) }).await;
    }
    let kind = match (here_only, live) {
        (true, true) => ReleaseKind::StandDown,
        (true, false) => ReleaseKind::SelfRelease { ended: true },
        (false, _) => ReleaseKind::Terminated,
    };
    leave(ctx, guard, kind, &mut steps).await;
    steps.close(ctx, call_ref, "the release of a call from its record");
}

/// Release the runtime state of `call_ref` as `kind`, a step of `steps`; one
/// that panics is taken again with the copy out of the live map.
async fn leave(ctx: &Arc<RouterCtx>, guard: &TurnGuard, kind: ReleaseKind, steps: &mut Steps) {
    let call_ref = guard.call_ref();
    if !steps.run(release_call(ctx, guard, kind)).await {
        ctx.state.drop_local(call_ref);
        steps.run(release_call(ctx, guard, ReleaseKind::Terminated)).await;
    }
}

/// `call` forced terminal at `now_ms`.
fn forced(call: Call, now_ms: i64) -> Call {
    discharge_result(call, now_ms).call
}

/// Write, a step of `steps`, the CDR of `call`, ended at `now_ms` as `end` has
/// it or, when `end` panics, as its record stands; `false` when the write
/// panicked.
async fn write_cdr(
    ctx: &RouterCtx,
    call: &Call,
    now_ms: i64,
    end: fn(Call, i64) -> Call,
    steps: &mut Steps,
) -> bool {
    let mut ended = None;
    steps.run(async { ended = Some(end(call.clone(), now_ms)) }).await;
    steps.run(ctx.cdr.write(ended.as_ref().unwrap_or(call), now_ms)).await
}

/// Answer the caller's initial INVITE the bare 503 (ADR-0022) when `call`
/// states no final to it, under the tag her provisionals carried.
async fn refuse_unanswered(ctx: &RouterCtx, call: &Call) {
    let a_leg = &call.a_leg;
    if a_leg.invite_final_sent().is_some() {
        return;
    }
    let Ok(invite) = rebuild_a_leg_invite(&call.a_leg_invite) else { return };
    let Some(src) = sip_net::ip_socket_addr(&a_leg.source.address, a_leg.source.port) else {
        return;
    };
    let shown = a_leg.own_tag.clone().filter(|tag| !tag.is_empty());
    let tag = shown.unwrap_or_else(|| b2bua_core::caller_tags::own(call));
    let advertised = &ctx.config.minted_final_advertisement;
    let Ok(refusal) = build_unborn_503(&invite, tag, advertised) else { return };
    let home = ctx.config.home_index(a_leg.home.as_deref()).unwrap_or_default();
    admit::send(&ctx.txn, refusal, &invite, (src, home)).await;
}

#[cfg(test)]
mod operator_final_tests;
#[cfg(test)]
mod queued_tests;
#[cfg(test)]
mod stated_final_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod unforced_cdr_tests;
#[cfg(test)]
mod verdict_final_tests;
