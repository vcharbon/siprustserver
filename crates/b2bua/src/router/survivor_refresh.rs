//! The survivor's refresh of a gone primary's calls (ADR-0040 decision 7):
//! while a call's primary reads departed or dead here, this node serves the
//! call, and the call's limiter set stays counted whether a copy of it is
//! resident here or not. A resident copy refreshes itself on its turns, and a
//! copy shed with its refresh timer is marked by the next pass; every other
//! counted Active body of the primary's backup partition is marked due on the
//! worker's refresh batch once per walk period, read from the body as it
//! stands, with no set: the refresh extends a set the limiter holds and never
//! re-creates one released or lapsed. So a call that ended here, or whose body
//! is gone, is never refreshed after its release, and one the primary ended
//! unseen here stays released. With no peer departed and no dead verdict
//! standing, a pass reads no replica metadata.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use call::CallModelState;
use futures_util::FutureExt;
use tokio::time::Instant;

use super::dead_verdict::peer_read_dead;
use super::departure::peer_departed;
use super::RouterCtx;
use crate::limiter::LimiterHeld;
use crate::metrics::LimiterTask;
use crate::store::PartitionRole;
use crate::turn_probe::SharedStep;
use shared_loop::AbortOnDrop;

/// How many bodies the pass reads between two pauses.
const CHUNK: usize = 256;

/// One pass per walk period (the refresh period, never shorter than the
/// refresh tick), each starting one period after the previous one started
/// (at once when that pass ran longer), the period read anew before each
/// (the learnt lease moves it), until the task is aborted with the worker. A
/// pass that panics is logged and counted, and the next runs as scheduled.
pub(crate) async fn run(ctx: Arc<RouterCtx>) {
    let mut started = Instant::now();
    loop {
        let period = ctx.limiter.walk_period();
        tokio::time::sleep_until(sip_clock::deadline::after(started, period)).await;
        started = Instant::now();
        let mut running = AbortOnDrop(observe::spawn_keeping_node(pass(ctx.clone(), period)));
        if let Err(e) = (&mut running.0).await {
            if e.is_panic() {
                panicked(&ctx);
                tracing::error!(
                    node = observe::node(),
                    "the survivor's limiter refresh pass panicked; it runs again next period"
                );
            }
        }
    }
}

/// Mark due the set of every counted Active call of a departed or read-dead
/// primary that has no copy resident here, the marks spread over a quarter of
/// `period`: a dead peer's whole partition never lands on the batch at once. A
/// body that panics is logged and counted, and those behind it are marked.
async fn pass(ctx: Arc<RouterCtx>, period: Duration) {
    if !any_peer_gone(&ctx) {
        return;
    }
    let gone = |primary: &String| peer_departed(&ctx, primary) || peer_read_dead(&ctx, primary);
    let refs: Vec<String> = ctx
        .state
        .partition_primaries(PartitionRole::Backup)
        .iter()
        .filter(|primary| gone(primary))
        .flat_map(|primary| ctx.state.partition_refs(PartitionRole::Backup, primary))
        .collect();
    let chunks = u32::try_from(refs.len().div_ceil(CHUNK)).unwrap_or(u32::MAX);
    let pause = (period / 4).checked_div(chunks).unwrap_or_default();
    for (i, chunk) in refs.chunks(CHUNK).enumerate() {
        if i > 0 {
            tokio::time::sleep(pause).await;
        }
        for call_ref in chunk {
            let marking = AssertUnwindSafe(refresh_unless_resident(&ctx, call_ref));
            if marking.catch_unwind().await.is_err() {
                panicked(&ctx);
                tracing::error!(
                    node = observe::node(),
                    call_ref,
                    "marking a gone primary's call for its limiter refresh panicked; the pass goes on"
                );
            }
        }
    }
}

fn panicked(ctx: &RouterCtx) {
    ctx.metrics.limiter().count_task_restart(LimiterTask::SurvivorRefresh);
}

/// Whether some peer may read departed or dead here, read without a lock on
/// the replica metadata: a departed peer is counted, and a dead verdict acted.
fn any_peer_gone(ctx: &RouterCtx) -> bool {
    ctx.peer_streams.as_ref().is_some_and(|s| s.departed_count().any())
        || ctx.dead_verdicts.any_acted()
}

/// Mark `call_ref`'s key due, with no set, when no copy of it is resident
/// here and its body is a counted Active call.
async fn refresh_unless_resident(ctx: &RouterCtx, call_ref: &str) {
    if ctx.state.contains(call_ref) {
        return;
    }
    ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Refresh(call_ref));
    let Ok((body, _)) = ctx.state.peek_replica(call_ref).await else { return };
    let limiter = &body.call.limiter;
    if body.call.state == CallModelState::Active && limiter.counted() {
        ctx.limiter.refresh_due(limiter.key(), call_ref, &LimiterHeld::default());
    }
}

#[cfg(test)]
mod bench;
#[cfg(test)]
mod panicked_tests;
#[cfg(test)]
mod tests;
