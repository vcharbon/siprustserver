//! A placed call from the return of its Load body to its facts freed, in one
//! order:
//!
//! 1. **Seal.** At the verdict, before the runner's own teardown, the call's
//!    wire facts are sealed and each ladder lane is charged its failure
//!    ([`seal_at_verdict`]). A call whose runner never resolved has its
//!    lanes charged at the handover, its wire facts left unsealed.
//! 2. **Hold or settle in place** ([`hold`]), from the call's end read once
//!    at the handover: its instant, whether it failed, whether a client
//!    transaction of its endpoints is open (the retransmission engine's
//!    answer, what a hold waits on), whether an in-dialog request other
//!    than a BYE awaits its final, and whether a failed call was answered
//!    (the wire facts' answers, read only with outcome records: without them
//!    no record waits for its release). A call
//!    that settles in place gives up its permit here, read-locks `tails`
//!    instead until step 6, and waits for its client transactions to end.
//! 3. **Audit**, then the attached case's **checks** ([`verdict`]). What the
//!    audit of a failed call finds is read again at its record write, and
//!    stated only if it still stands ([`verdict::Beside`]): an ACK owed at
//!    the failure arrives during the release.
//! 4. **Class.** An accepted call whose wire facts are final is `degraded`
//!    by a failed in-dialog exchange ([`degraded`]). The from-user key is
//!    released while the endpoints still hold it, cleanly for an accepted
//!    ending, the ringing tally folded, and the reporter records the class
//!    with its sample ([`reporting`]). The class reads the verdict and the
//!    loss notes as they stand at the handover, or once a call settled in
//!    place; only an accepted call held awaiting a final, which ran
//!    unrecorded, is classed at its record write instead, once its release
//!    settled the exchange.
//! 5. **Record write, ladder fold, judge-bytes reading** ([`after`]), handed
//!    to the hold's [`Tail`](hold::Tail): at once for a call not held, after
//!    its release for a held one, whose record waits for the release only
//!    when a final is awaited, or the failed call's audit found something, or
//!    it was answered: its record states whether the teardown BYE released
//!    the dialog, so it reads that BYE's final, retransmitted until answered
//!    (RFC 3261 §17.1.2). A stopped run cuts a failed call's release short
//!    of its own bound, and the record reads what stands then. The write
//!    settles the call's final outcome, which the fold reads, and leaves the
//!    message sample of a failed call that ran unrecorded. The reading, last,
//!    frees the call's loss-fact store: no reader of it runs after.
//! 6. **Round trips, in-flight decrement, release, free.** The call's task
//!    ends here, giving up its permit, or the `tails` read lock of a call
//!    settled in place. A held call's release outlives it: it holds the
//!    `tails` lock instead of a permit, and the call's network and
//!    endpoints, so the taps keep feeding the wire facts and the loss-fact
//!    store after the record write of a call that awaited nothing; its
//!    share of the call's facts goes when the release ends. Past these two
//!    points the reporter keeps only a sample's rendered page and detail.

mod after;
mod hold;
mod in_flight;
mod reporting;
mod verdict;

use std::sync::Arc;

use e2e_model::model::Input;
use scenario_harness::actor::{ScenarioVerdict, UNSENT};
use scenario_harness::{Agent, AgentBinder, WaiverScope};
use tokio::sync::OwnedSemaphorePermit;

use crate::call_rtt::CallRtts;
use crate::case::LoadCase;
use crate::class::{CallOutcome, ResultClass};
use crate::ctx::CallCtx;
use crate::driver::Run;
use crate::loss_store::LossStore;
use crate::mux::{CallTally, MuxNetwork};
use crate::outcome::{record::degraded, CallWire};
use crate::scenarios::ScenarioId;
pub(crate) use in_flight::InFlight;
use verdict::Audit;

/// A placed call whose Load body returned, handed over whole.
pub(crate) struct Finished {
    pub(crate) id: ScenarioId,
    /// What the body returned, or the panic it raised.
    pub(crate) result: Result<ScenarioVerdict, crate::class::Panicked>,
    /// The scopes the body declared it waives (ADR-0024 §6).
    pub(crate) plan_waivers: Vec<WaiverScope>,
    pub(crate) case: Option<CallCase>,
    /// The call's correlation key.
    pub(crate) key: String,
    pub(crate) call: CallHandles,
    pub(crate) in_flight: InFlight,
    pub(crate) permit: OwnedSemaphorePermit,
}

/// The Test case attached to a call's mix entry, with what the call
/// resolved from it.
pub(crate) struct CallCase {
    pub(crate) case: Arc<LoadCase>,
    /// The resolved input the case's checks bind `${input.*}` against.
    pub(crate) input: Input,
    /// The sampled page's binding banner.
    pub(crate) banner: String,
}

/// What a call ran on: its context, its mux network and the taps behind it,
/// its binder and its endpoints.
pub(crate) struct CallHandles {
    pub(crate) ctx: CallCtx,
    pub(crate) rtts: CallRtts,
    pub(crate) tally: Arc<CallTally>,
    /// The call's wire facts, with outcome records only.
    pub(crate) wire: Option<CallWire>,
    /// The call's loss-fact store, fed by its network's endpoints.
    pub(crate) losses: Arc<LossStore>,
    pub(crate) net: Arc<MuxNetwork>,
    pub(crate) binder: AgentBinder,
    pub(crate) caller: Agent,
    pub(crate) callees: Vec<(&'static str, Agent)>,
}

/// Seal the call's wire facts and charge each ladder lane its failure when
/// `ctx`'s verdict resolves.
pub(crate) fn seal_at_verdict(ctx: &CallCtx, wire: &Option<CallWire>, tally: &Arc<CallTally>) {
    let (wire, tally) = (wire.clone(), tally.clone());
    ctx.on_resolved(move || {
        wire.iter().for_each(CallWire::seal);
        tally.mark_outcome();
    });
}

/// Settle `call` in the module's order; its final outcome.
pub(crate) async fn settle(call: Finished, run: &Run) -> CallOutcome {
    let Finished { id, result, plan_waivers, case, key, call, in_flight, permit } = call;
    let CallHandles { ctx, rtts, tally, wire, losses, net, binder, caller, callees } = call;
    tally.mark_outcome();
    let ended_at_ms = run.transport.clock.now_ms();
    let e2e = ctx.elapsed();
    let failed = !matches!(result, Ok(ScenarioVerdict::Success { .. }));
    let awaits = wire.as_ref().is_some_and(CallWire::awaits);
    let releases = failed && wire.as_ref().is_some_and(CallWire::answered);
    let end = hold::CallEnd { failed, open: net.awaits_peer(), recorded: binder.is_recording() };
    let echo_parties = net.echo_parties();
    let agents = (&caller, &callees[..]);
    let quiesce = run.call.teardown_quiesce;
    let (tail, held) =
        hold::hold(end, permit, (run.tails.clone(), &run.cut), net, agents, quiesce).await;

    let a = Audit { id, binder: &binder, ctx: &ctx, reporter: &run.reporter };
    let waivers = verdict::merged_waivers(case.as_ref(), plan_waivers, &echo_parties);
    let (outcome, accepted, found) = verdict::audited(result, &waivers, &a);
    let (outcome, checks) = verdict::checked(outcome, case.as_ref(), &a, run.call.via);
    let accepted_ok = matches!(outcome, CallOutcome::Ok { .. });
    let deferred = accepted_ok && awaits && tail.is_held();
    let outcome = match &wire {
        Some(w) if accepted_ok && !deferred => {
            w.excuse(&binder.loss_refusals(caller.name().to_string())());
            degraded(outcome, &w.facts())
        }
        _ => outcome,
    };
    let class = ResultClass::from(&outcome);
    if run.transport.correlation.is_from_user() {
        run.transport.core.release_key(&key, class.is_accepted());
    }
    run.reporter.record_ringing(ctx.ringing());
    let banner = case.as_ref().map(|c| c.banner.as_str());
    let classed = reporting::Classed { accepted, e2e, banner, checks: &checks };
    let case = reporting::case_of(&outcome, &ctx, wire.as_ref());
    let deferred = match deferred {
        true => Some(after::Deferred { checkpoints: ctx.take_checkpoints(), accepted }),
        false => {
            reporting::record(&outcome, &class, &case, &a, classed);
            None
        }
    };

    let fold = after::ladder_fold(&run.reporter, id, &tally);
    let excused = binder.loss_refusals(caller.name().to_string());
    let views = run.loss_views.clone().map(|slot| after::Views::new(slot, &binder));
    let state = binder.judge_state();
    let judged =
        after::Judged { reporter: run.reporter.clone(), state, losses, wire: wire.clone(), views };
    let sinks = (run.outcomes.clone(), wire);
    let notes = ctx.notes();
    let unsent = notes.iter().filter_map(|n| n.strip_prefix(UNSENT)).map(str::to_string).collect();
    let recorded = binder.is_recording();
    let beside = (!found.is_empty()).then(|| verdict::Beside { found, binder, waivers });
    let awaited = awaits || releases || beside.is_some();
    let produced = after::Producing { tally: tally.clone(), case, beside, unsent };
    let reporter = run.reporter.clone();
    let settled = run.settled.clone();
    let telling = after::Telling { reporter, id, recorded, e2e, deferred, settled };
    let write =
        after::outcome_write(sinks, telling, outcome.clone(), (ended_at_ms, produced), excused);
    tail.finish(write, fold, Box::new(judged.reading(id)), awaited);
    rtts.finish();
    drop(in_flight);
    drop(held);
    outcome
}
