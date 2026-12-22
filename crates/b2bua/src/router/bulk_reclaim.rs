//! The bulk reclaim in progress (ADR-0055 §8): the park pass over this node's
//! own `pri:{self}` partition, then the arming pass over the calls it parked,
//! each run a bounded batch per turn of the router loop. The loop takes other
//! work between two batches (`inbox`), and each batch ends with a yield to the
//! runtime, so one task poll spans one batch, plus, as a pass starts, one scan
//! of the partition's `callRef`s (the park pass) or of its parked calls' timers
//! (the arming pass): linear in the partition, but a light read per call with
//! no body decoded. No poll nears the stuck-poll watchdog's threshold
//! (ADR-0057 §6), and the router's pulse turns with every batch.
//!
//! A copy of an initial INVITE the loop takes during the park pass, whose
//! call's batch has not run yet, has that call parked first, ahead of its
//! batch ([`BulkReclaim::park_ahead`]): the copy meets its call parked, as it
//! would behind a pass of one turn, and is judged as a parked call's copy is
//! (`unrestored`). Any other event naming a call not parked yet reclaims it
//! from the store on demand, as for any call of this node's not resident here,
//! and is served at once; the pass then finds the call resident and passes over
//! it. A request whose Request-URI names no call of ours rides the
//! unattributed lane, which the loop takes after every batch is run
//! (ADR-0050 §13).
//!
//! A park pass that ends counts the `ReclaimAll`s it covers in the node's
//! readiness (`repl::BulkReclaims`): a restarted node reads NotReady, and the
//! proxy routes it nothing, until its first park pass ends, though its router
//! answers between batches. While a pass runs, the readmission gate holds the
//! reclaim commands and releases nothing. A `ReclaimAll` taken while a pass
//! runs starts another park pass on the batch turn after that one ends, once
//! the commands released behind its arming ran.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::deferred_parks::DeferredParks;
use super::readmission::ReadmissionGate;
use super::reclaim::{self, Arming, BatchEnd, Deferral, ParkTally};
use super::{ReplCommand, RouterCtx};
use b2bua_sdk::event::CallEvent;

/// The calls one batch takes.
const BATCH: usize = 128;

/// The bulk reclaim's pass in progress, if any.
#[derive(Default)]
pub(super) struct BulkReclaim {
    pass: Option<Pass>,
    /// A `ReclaimAll` was taken while a pass ran, or a pass is due to start.
    again: bool,
    /// The `ReclaimAll`s taken so far.
    taken: u64,
}

enum Pass {
    /// The calls of the partition not parked yet, in `callRef` order, and the
    /// `ReclaimAll`s taken as the pass started, which it covers.
    Park { pending: BTreeSet<String>, tally: ParkTally, covers: u64 },
    /// The arming, and the commands the gate released behind it.
    Arm { arming: Arming, then: Vec<ReplCommand> },
}

impl BulkReclaim {
    /// Whether a pass has a batch to run, or a park pass is due to start.
    pub(super) fn due(&self) -> bool {
        self.pass.is_some() || self.again
    }

    /// Start the park pass of a `ReclaimAll`, or another on the batch turn
    /// after the pass in progress ends.
    pub(super) fn reclaim_all(&mut self, ctx: &RouterCtx, readmission: &mut ReadmissionGate) {
        self.taken += 1;
        if self.due() {
            self.again = true;
            return;
        }
        self.start_park(ctx, readmission);
    }

    fn start_park(&mut self, ctx: &RouterCtx, readmission: &mut ReadmissionGate) {
        readmission.pass_starts();
        let pending = reclaim::own_partition(ctx);
        let covers = self.taken;
        self.pass = Some(Pass::Park { pending, tally: ParkTally::start(ctx), covers });
    }

    /// Start the arming pass the gate released: the parked calls and the
    /// `deferred` parks, then the commands `then`.
    pub(super) fn arm(
        &mut self,
        ctx: &RouterCtx,
        readmission: &mut ReadmissionGate,
        parks: &DeferredParks,
        deferred: Vec<String>,
        then: Vec<ReplCommand>,
    ) {
        readmission.pass_starts();
        let arming = Arming::start(ctx, deferred, parks.unarmed());
        self.pass = Some(Pass::Arm { arming, then });
    }

    /// Run the next batch, the first of a park pass a `ReclaimAll` asked for
    /// meanwhile when none is in progress, then yield to the runtime. Returns
    /// the commands to run now: those the gate released behind an arming that
    /// just ended, which run before any other pass starts.
    pub(super) async fn step(
        &mut self,
        ctx: &Arc<RouterCtx>,
        readmission: &mut ReadmissionGate,
        parks: &mut DeferredParks,
    ) -> Vec<ReplCommand> {
        if self.pass.is_none() && std::mem::take(&mut self.again) {
            self.start_park(ctx, readmission);
        }
        let then = match self.pass.take() {
            None => Vec::new(),
            Some(Pass::Park { mut pending, mut tally, covers }) => {
                for _ in 0..BATCH {
                    let Some(call_ref) = pending.pop_first() else { break };
                    if let Some(deferral) = reclaim::park_one(ctx, &call_ref, &mut tally).await {
                        defer(deferral, readmission, parks);
                    }
                }
                if pending.is_empty() {
                    tally.report(ctx);
                    ctx.readiness.bulk_reclaims().parked(covers);
                    self.parked(ctx, readmission, parks);
                } else {
                    self.pass = Some(Pass::Park { pending, tally, covers });
                }
                Vec::new()
            }
            Some(Pass::Arm { mut arming, then }) => match arming.arm_batch(ctx, BATCH).await {
                BatchEnd::More => {
                    self.pass = Some(Pass::Arm { arming, then });
                    Vec::new()
                }
                BatchEnd::Done => {
                    after_arming(parks, arming.finish(ctx));
                    readmission.pass_ends();
                    then
                }
                BatchEnd::NotReady => {
                    readmission.arming_stopped(arming.stop(ctx), then);
                    Vec::new()
                }
            },
        };
        tokio::task::yield_now().await;
        then
    }

    /// Park the call whose initial INVITE `event` copies now when the park
    /// pass has not taken it yet, so the copy meets it parked.
    pub(super) async fn park_ahead(
        &mut self,
        ctx: &Arc<RouterCtx>,
        event: &CallEvent,
        readmission: &mut ReadmissionGate,
        parks: &mut DeferredParks,
    ) {
        let Some(Pass::Park { pending, tally, .. }) = &mut self.pass else { return };
        let Some(call_ref) = super::resolve::initial_invite_named(ctx, event) else { return };
        if !pending.remove(&call_ref) {
            return;
        }
        if let Some(deferral) = reclaim::park_one(ctx, &call_ref, tally).await {
            defer(deferral, readmission, parks);
        }
    }

    /// The park pass ended: its arming starts now when the gate is open and
    /// holds nothing, else the gate holds it.
    fn parked(
        &mut self,
        ctx: &RouterCtx,
        readmission: &mut ReadmissionGate,
        parks: &DeferredParks,
    ) {
        readmission.pass_ends();
        if let Some(deferred) = readmission.arm_now() {
            self.arm(ctx, readmission, parks, deferred, Vec::new());
        }
    }
}

/// Note a park deferred to a turn of the call's own queue: ingress serves the
/// call from its scanned body until its deferred arming ran, and the gate
/// arms it with the rest.
fn defer(deferral: Deferral, readmission: &mut ReadmissionGate, parks: &mut DeferredParks) {
    let Deferral { call_ref, scanned } = deferral;
    if let Some(call) = scanned {
        parks.defer(call);
    }
    readmission.defer([call_ref]);
}

/// Note how an arming pass left each deferred call: its arming queued, or
/// discarded by the call's released queue, the call ended and no longer
/// deferred.
fn after_arming(parks: &mut DeferredParks, arming: Vec<(String, bool)>) {
    for (call_ref, queued) in arming {
        if queued {
            parks.arming(&call_ref);
        } else {
            parks.armed(&call_ref);
        }
    }
}
