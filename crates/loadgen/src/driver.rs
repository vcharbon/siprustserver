//! The load driver: a CPS governor that spawns one `Send` task per call onto a
//! shared multi-threaded runtime, bounded by a max-in-flight semaphore, picking
//! scenarios by weighted random. Each per-call task takes its correlation key
//! (minted, or the resolved caller's From user under from-user correlation),
//! binds its agents on the **mux** (one socket per defined endpoint address,
//! many dialogs demuxed), runs the scenario inside a `catch_unwind` boundary (a
//! panic is a *counted* failure, never a worker abort), and hands the finished
//! call to the `settlement`, which holds or settles it, classes
//! and records it. A call whose key is missing or unusable is recorded
//! `rejected` before any datagram; one whose number is held by a concurrent
//! call or cooling after a failed call re-draws from its case's pool, and is
//! `rejected` only when every draw is unavailable.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use scenario_harness::actor::ScenarioVerdict;
use scenario_harness::realcall::{RunStop, ScenarioId};
use scenario_harness::WaiverScope;
use sip_clock::Clock;
use sip_net_testkit::NamedLoss;
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};

use crate::beside::{self, Beside, Starting};
use crate::class::{CallOutcome, Panicked};
use crate::ctx::{CallCtx, CallEnv};
use crate::loss_store::LossStore;
use crate::mix_entry::{LoadBody, MixEntry};
use crate::mux::{CallTally, CopyTap, Correlation, MuxCore, TeeTap};
use crate::outcome::{CallWire, OutcomeSink};
use crate::rate::{Governor, RateHandle};
use crate::report::Reporter;
use crate::settlement::{self, CallCase, CallHandles, Finished, InFlight};
use crate::{call_rtt::CallRtts, call_task::call_task};

mod binding;
mod call_config;
mod one_call;
mod record;
mod seeds;
pub(crate) use binding::CALLER;
use binding::{bind_agents, bind_refusal, call_binder, call_key, call_routing, KEY_DRAWS};
pub use call_config::{CallConfig, CallTuning};
pub use one_call::{LossViews, OneCall};
pub(crate) use one_call::{LossViewsSlot, SettledSlot};
use record::record_unrun;
use seeds::{next_seed, xorshift};

/// How long a stopped run waits for its calls to end. A failed call still
/// released a second before then is recorded as it stands.
pub const STOP_BOUND: Duration = Duration::from_secs(10);

/// What a stopped run keeps of its [`STOP_BOUND`] for the records of the
/// failed calls it releases no further.
const RELEASES_CUT: Duration = Duration::from_secs(1);

/// The mux transport the driver binds calls on.
pub struct MuxTransport {
    pub core: Arc<MuxCore>,
    /// The caller (UAC) endpoint address.
    pub uac_addr: SocketAddr,
    /// The callee (UAS) endpoint address (the SUT routes the b-leg here). Equal
    /// to [`uac_addr`](Self::uac_addr) in the shared-socket layout, where the
    /// SUT returns each new leg to the ip:port that originated the call.
    pub uas_addr: SocketAddr,
    /// The transfer-target (REFER) endpoint address, also that of a callee leg
    /// told apart by its address ([`e2e_model::LegSpec::ruri_prefixes`]).
    pub refer_addr: SocketAddr,
    /// How the correlation token travels through the SUT.
    pub correlation: Correlation,
    /// Per-recv wall-clock timeout.
    pub recv_timeout: Duration,
    /// The one process-wide clock every per-call binder records on (created once
    /// at startup), so all call timelines sit on a single monotonic-anchored axis.
    pub clock: Clock,
}

/// The settings [`Driver::new`] builds a driver from.
pub struct DriverCfg {
    pub cps: f64,
    pub duration: Duration,
    pub max_in_flight: usize,
    pub seed: u64,
    pub call: CallConfig,
    /// The robustness knobs applied to every call unless a per-scenario entry
    /// overrides them.
    pub default_tuning: CallTuning,
    /// Per-scenario-id overrides of [`Self::default_tuning`] (keyed by the
    /// scenario's stable id / CLI name).
    pub tuning: HashMap<String, CallTuning>,
    /// The final the run declares its SUT refuses a call with under overload:
    /// a non-emergency call refused with it before it connects ends on its
    /// `refused_overload` branch ([`CallEnv::overload_reject`]). `None`
    /// accepts no undeclared refusal.
    pub overload_reject: Option<u16>,
}

/// What every call of a run reads: where it is reported, what it binds on,
/// its settings, and where its record and its release go.
#[derive(Clone)]
pub(crate) struct Run {
    pub(crate) reporter: Arc<Reporter>,
    pub(crate) transport: Arc<MuxTransport>,
    pub(crate) call: Arc<CallConfig>,
    /// The base of every call's id-seed window.
    pub(crate) seed: u64,
    pub(crate) overload_reject: Option<u16>,
    /// Where each placed call's outcome record goes; `None` = no records.
    pub(crate) outcomes: Option<Arc<OutcomeSink>>,
    /// Read-held by each held call's release; the drain write-locks it.
    pub(crate) tails: Arc<RwLock<()>>,
    /// Where a one-call run is handed its call's loss facts; `None` on a run.
    pub(crate) loss_views: Option<LossViewsSlot>,
    /// Where a one-call run is handed its call's final outcome, as its record
    /// write settles it; `None` on a run.
    pub(crate) settled: Option<SettledSlot>,
    /// The faults of a call's network; `None`: drawn from the call's id-seed
    /// window, no message lost by name.
    pub(crate) faults_of: Option<FaultsOf>,
    /// Told every copy of every call beside the call's own loss store.
    pub(crate) copy_tap: Option<Arc<dyn CopyTap>>,
    /// What the run's product runs beside each call.
    pub(crate) beside: Option<Arc<dyn Beside>>,
    /// The run's stop, each call's own.
    pub(crate) stop: RunStop,
    /// The stop of the failed calls' releases, [`RELEASES_CUT`] before a
    /// stopped run gives up on its calls.
    pub(crate) cut: RunStop,
}

/// The faults of one call's simulated network, beside the rates its tuning
/// states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallFaults {
    /// What its random faults (loss, duplication, late delivery, echo) are
    /// drawn from.
    pub seed: u64,
    /// The one message lost by name.
    pub lost: Option<NamedLoss>,
}

/// A call's network faults from its shape's id and its correlation token:
/// what makes a call replay with the faults it met in a run.
pub type FaultsOf = Arc<dyn Fn(ScenarioId, &str) -> CallFaults + Send + Sync>;

/// Offers calls at the live CPS target, one task per call picked from the
/// weighted mix, shedding a call when `max_in_flight` calls are running.
pub struct Driver {
    /// The live-tunable offered rate (milli-cps under the hood). Seeded from
    /// `cfg.cps`; `POST /rate` re-targets it and the governor re-anchors its grid.
    rate: RateHandle,
    duration: Duration,
    max_in_flight: usize,
    scenarios: Vec<MixEntry>,
    total_weight: f64,
    sem: Arc<Semaphore>,
    default_tuning: CallTuning,
    tuning: HashMap<String, CallTuning>,
    run: Run,
}

impl Driver {
    pub fn new<M: Into<MixEntry>>(
        cfg: DriverCfg,
        scenarios: Vec<M>,
        reporter: Arc<Reporter>,
        transport: Arc<MuxTransport>,
    ) -> Self {
        let scenarios: Vec<MixEntry> = scenarios.into_iter().map(Into::into).collect();
        assert!(!scenarios.is_empty(), "loadgen needs at least one scenario");
        let total_weight = scenarios.iter().map(|e| e.weight).sum();
        for e in &scenarios {
            let tuned = cfg.tuning.get(e.id).unwrap_or(&cfg.default_tuning);
            reporter.declare_retransmit(e.id, tuned.retransmit);
        }
        Self {
            rate: RateHandle::new(cfg.cps),
            duration: cfg.duration,
            max_in_flight: cfg.max_in_flight,
            scenarios,
            total_weight,
            sem: Arc::new(Semaphore::new(cfg.max_in_flight)),
            default_tuning: cfg.default_tuning,
            tuning: cfg.tuning,
            run: Run {
                reporter,
                transport,
                call: Arc::new(cfg.call),
                seed: cfg.seed.max(1),
                overload_reject: cfg.overload_reject,
                outcomes: None,
                tails: Arc::default(),
                loss_views: None,
                settled: None,
                faults_of: None,
                copy_tap: None,
                beside: None,
                stop: RunStop::new(),
                cut: RunStop::new(),
            },
        }
    }

    /// Tell `tap` every copy each call's endpoints send or take, with the
    /// fate the network gave it ([`CopyTap`]), beside the call's own loss
    /// store, whose place a received copy takes.
    pub fn with_copy_tap(mut self, tap: Arc<dyn CopyTap>) -> Self {
        self.run.copy_tap = Some(tap);
        self
    }

    /// Run `beside` beside each call ([`Beside`]).
    pub fn with_beside(mut self, beside: Arc<dyn Beside>) -> Self {
        self.run.beside = Some(beside);
        self
    }

    /// Take each call's network faults from `faults_of` rather than the call's
    /// place in the run, so the call replays alone with the faults it met.
    pub fn with_call_faults(mut self, faults_of: FaultsOf) -> Self {
        self.run.faults_of = Some(faults_of);
        self
    }

    /// Resolve the [`CallTuning`] for a scenario: its per-id override if any, else
    /// the global default.
    fn tuning_for(&self, id: &str) -> CallTuning {
        self.tuning.get(id).copied().unwrap_or(self.default_tuning)
    }

    /// Write one outcome record per placed call into `sink`, and count the
    /// calls never placed (shed, or refused before any datagram).
    pub fn with_outcomes(mut self, sink: Arc<OutcomeSink>) -> Self {
        self.run.outcomes = Some(sink);
        self
    }

    pub fn reporter(&self) -> &Arc<Reporter> {
        &self.run.reporter
    }

    /// A clone of the live rate handle — hand it to the `/rate` HTTP surface (and
    /// read the current target for the `loadgen_target_cps` gauge). Re-targeting it
    /// re-anchors the governor's grid on the next slot.
    pub fn rate_handle(&self) -> RateHandle {
        self.rate.clone()
    }

    /// The run's stop: raised, no further call is placed and each call in
    /// flight ends on both its sides by the caller's CANCEL or BYE, the run
    /// finishing within [`STOP_BOUND`].
    pub fn stop_handle(&self) -> RunStop {
        self.run.stop.clone()
    }

    fn pick(&self, rng: &mut u64) -> &MixEntry {
        let r = (xorshift(rng) as f64 / u64::MAX as f64) * self.total_weight;
        let mut acc = 0.0;
        for entry in &self.scenarios {
            acc += entry.weight;
            if r <= acc {
                return entry;
            }
        }
        self.scenarios.last().unwrap()
    }

    /// Run the load for the configured duration, then drain in-flight calls.
    ///
    /// The spawn cadence is the [`Governor`] — a re-anchoring fixed-grid CPS
    /// scheduler that reads the shared [`RateHandle`] on every slot, so
    /// `POST /rate` re-targets it live (a rate change re-anchors the grid so a cut
    /// fires no catch-up burst and a raise takes effect within one slot; `cps == 0`
    /// pauses new-call admission while in-flight calls run untouched). A catch-up
    /// burst is bounded by the max-in-flight semaphore — the excess is shed+counted,
    /// never an unbounded spawn storm.
    pub async fn run(&self) {
        let mut rng = self.run.seed;
        let mut governor = Governor::new(self.rate.clone(), self.duration);
        let run = Arc::new(self.run.clone());

        while self.next_slot(&mut governor).await.is_some() {
            let entry = self.pick(&mut rng).clone();
            if let Some(sink) = &run.outcomes {
                sink.offered(entry.id);
            }
            let permit = match self.sem.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    run.reporter.inc_shed(entry.id);
                    if let Some(sink) = &run.outcomes {
                        sink.not_placed(entry.id, "shed");
                    }
                    continue;
                }
            };
            let (id, tuning) = (entry.id, self.tuning_for(entry.id));
            let call = run_one(entry, run.clone(), tuning, permit);
            tokio::spawn(call_task(call, id, run.outcomes.clone()));
        }
        self.drain().await;
    }

    /// The governor's next slot, `None` too once the run is stopped.
    async fn next_slot(&self, governor: &mut Governor) -> Option<()> {
        tokio::select! {
            slot = governor.next_slot() => slot,
            _ = self.run.stop.stopped() => None,
        }
    }

    /// Wait for every in-flight call (its permit), then every held call's
    /// release (the `tails` lock); on a stopped run, [`STOP_BOUND`] at most
    /// from its stop, the failed calls' releases cut [`RELEASES_CUT`] before.
    async fn drain(&self) {
        let ended = async {
            let _ = self.sem.acquire_many(self.max_in_flight as u32).await;
            let _ = self.run.tails.write().await;
        };
        let given_up = async {
            self.run.stop.stopped().await;
            tokio::time::sleep(STOP_BOUND - RELEASES_CUT).await;
            self.run.cut.stop();
            tokio::time::sleep(RELEASES_CUT).await;
        };
        tokio::select! {
            _ = ended => {}
            _ = given_up => {}
        }
    }
}

/// The copy tap of one call of `run`: its loss store, then the run's own tap
/// and the whole message log, where the run has them.
fn copy_taps(losses: &Arc<LossStore>, run: &Run) -> Arc<dyn CopyTap> {
    let log = run.outcomes.as_ref().and_then(|sink| sink.messages.as_ref());
    let whole = log.and_then(|log| log.copy_tap(run.transport.clock.clone()));
    let store: Arc<dyn CopyTap> = losses.clone();
    let then = run.copy_tap.clone().into_iter().chain(whole);
    then.fold(store, |first, then| Arc::new(TeeTap::new(first, then)))
}

/// One call, admitted under `permit`: bind its agents, run its Load body,
/// hand it to the [`settlement`]. `Send + 'static`, so it
/// runs on the shared multi-threaded runtime; its final outcome, or the
/// outcome it was refused with before any datagram.
///
/// Under from-user correlation a drawn number held by a concurrent call or
/// cooling after a failed one is re-drawn from the case's pool, so one
/// number's contention never fails a call a free number could carry. Each
/// draw resolves the call's binding from its attached Test case (pool walk
/// and token expansion): the From/To/R-URI of its INVITE, its dwells over
/// the run's defaults, its sampled page's banner and the input its checks
/// bind; a call with no case takes the defaults. A sampled call collects
/// message anchors (ADR-0019) for its case's checks.
pub(crate) async fn run_one(
    entry: MixEntry,
    run: Arc<Run>,
    tuning: CallTuning,
    permit: OwnedSemaphorePermit,
) -> CallOutcome {
    let Run { reporter, transport, call, seed, overload_reject, outcomes, faults_of, .. } = &*run;
    let seed_base = *seed;
    let wire = outcomes.as_ref().map(|sink| {
        let wire = CallWire::new(transport.clock.clone());
        let wire = wire.with_leg_headers(sink.leg_headers.clone());
        if sink.connections.is_some() {
            wire.with_instants()
        } else {
            wire
        }
    });
    let in_flight = InFlight::admit(reporter.clone());
    let MixEntry { id, body, case, legs, emergency, challenge_responder, weight: _ } = entry;

    let from_user = transport.correlation.is_from_user();
    let record = reporter.should_record(id);
    let draws = if from_user && case.is_some() { KEY_DRAWS } else { 1 };
    let mut draw = 0;
    let losses = LossStore::new(tuning.loses_copies() || faults_of.is_some(), wire.clone());
    let copies = copy_taps(&losses, &run);
    let ctx = CallCtx::new().with_loss_notes(losses.notes()).with_stop(run.stop.clone());
    let rtts = CallRtts::new(reporter.clone(), id);
    let tally = Arc::new(CallTally::new(CALLER).with_late_sink(reporter.late_sink(id)));
    let (core, dwells, bound, token, net, binder, alice, callee_agents) = loop {
        draw += 1;
        let (core, dwells, bound) = match case.as_ref().map(|c| c.resolve()) {
            Some(r) => (r.core, r.dwells, Some((r.input, r.banner))),
            None => (Default::default(), Default::default(), None),
        };
        let nonce = outcomes.as_ref().map(|sink| sink.call_id_nonce.as_str());
        let token = match call_key(&transport.correlation, core.from.as_deref(), nonce) {
            Ok(key) => key,
            Err(reason) => {
                return record_unrun(reporter, outcomes, id, CallOutcome::Rejected(reason))
            }
        };
        let faults = match faults_of {
            Some(faults_of) => faults_of(id, &token),
            None => CallFaults { seed: next_seed(seed_base), lost: None },
        };
        let mux_net = transport
            .core
            .network_tuned(
                call_routing(transport, legs, &token),
                tuning.drop_rate,
                tuning.retransmit,
                faults.seed,
                tuning.drop_nth,
            )
            .with_faults(tuning.faults)
            .with_named_loss(faults.lost)
            .with_rtt_sink(rtts.sink())
            .with_tally(tally.clone())
            .with_copy_tap(copies.clone());
        let mux_net = match &run.beside {
            Some(beside) => mux_net.with_others(beside.network()),
            None => mux_net,
        };
        let messages = outcomes.as_ref().and_then(|sink| sink.messages.as_ref());
        let net = Arc::new(match (&wire, messages) {
            (Some(w), Some(log)) => {
                mux_net.with_wire_tap(log.tap(transport.clock.clone(), w.tap()))
            }
            (Some(w), None) => mux_net.with_wire_tap(w.tap()),
            (None, _) => mux_net,
        });
        let timing = (transport.clock.clone(), transport.recv_timeout);
        let binder = call_binder(net.clone(), timing, record, &losses);
        binder.seed_ids(next_seed(seed_base));
        if let Some(sink) = outcomes {
            binder.call_id_nonce(&sink.call_id_nonce);
        }
        match bind_agents(&binder, transport, legs).await {
            Ok((alice, callees)) => {
                break (core, dwells, bound, token, net, binder, alice, callees)
            }
            Err(e) => match bind_refusal(&e) {
                CallOutcome::Rejected(_) if draw < draws => continue,
                outcome => return record_unrun(reporter, outcomes, id, outcome),
            },
        }
    };
    let starting = Starting {
        id,
        token: &token,
        clock: &transport.clock,
        binder: &binder,
        caller: &alice,
        callees: &callee_agents,
    };
    let beside = match beside::start(&run, &starting) {
        Ok(beside) => beside,
        Err(why) => {
            let unplaced = CallOutcome::Panic(format!("beside the call: {why}").into());
            return record_unrun(reporter, outcomes, id, unplaced);
        }
    };
    let key = token.clone();
    let agent_for = |role: &str| callee_agents.iter().find(|(r, _)| *r == role).map(|(_, a)| a);
    let bob = agent_for("bob").unwrap_or(&callee_agents[0].1);
    if record {
        ctx.enable_anchor_collection();
    }
    settlement::seal_at_verdict(&ctx, &wire, &tally);

    let env = CallEnv {
        alice: &alice,
        bob,
        bob2: agent_for("bob2"),
        charlie: agent_for("charlie"),
        callees: callee_agents.iter().map(|(role, agent)| (*role, agent)).collect(),
        media: beside.as_ref().map(|beside| beside.media()).unwrap_or_default(),
        via: call.via,
        stamp: transport.correlation.stamp(&token),
        token,
        emergency,
        overload_reject: *overload_reject,
        core,
        egress: call.egress.clone(),
        challenge_responder: challenge_responder.clone(),
        wait_ceiling: call.final_wait,
        options_hold: call.options_hold,
        options_cadence: dwells.options_cadence.unwrap_or(call.options_cadence),
        ring_delay: dwells.ring_delay.unwrap_or(call.ring_delay),
        talk_time: dwells.talk_time.unwrap_or(call.talk_time),
        reinvite_gap: dwells.reinvite_gap.unwrap_or(call.reinvite_gap),
        long_hold: dwells.long_hold.unwrap_or(call.long_hold),
    };
    let (result, plan_waivers) = run_body(&body, &env, &ctx).await;
    drop(env);
    if let Some(beside) = beside {
        beside.ended(&binder).await;
    }

    let case = case.zip(bound).map(|(case, (input, banner))| CallCase { case, input, banner });
    let call = CallHandles {
        ctx,
        rtts,
        tally,
        wire,
        losses,
        net,
        binder,
        caller: alice,
        callees: callee_agents,
    };
    let finished = Finished { id, result, plan_waivers, case, key, call, in_flight, permit };
    settlement::settle(finished, &run).await
}

/// Build the call's Load body once and run it behind its panic boundary: the
/// verdict, or the panic of its build or its run, and the waivers the built
/// body declares (ADR-0024 §6). A build guard error is the call's `build`
/// failure. An actor scenario rides the per-endpoint reactor runner, which
/// owns the per-actor teardown scopes. A panic is read where it is caught,
/// its site with it ([`Panicked::caught`]).
async fn run_body(
    body: &LoadBody,
    env: &CallEnv<'_>,
    ctx: &CallCtx,
) -> (Result<ScenarioVerdict, Panicked>, Vec<WaiverScope>) {
    scenario_harness::panic_site::install();
    match body {
        LoadBody::Actor(scenario) => {
            match std::panic::catch_unwind(AssertUnwindSafe(|| scenario.build(env))) {
                Ok(Ok(call)) => {
                    let waivers = call.waivers();
                    let run = scenario_harness::actor::run_built_actor_call(call, env, ctx);
                    let result = AssertUnwindSafe(run).catch_unwind().await;
                    (result.map_err(Panicked::caught), waivers)
                }
                Ok(Err(e)) => (Ok(ScenarioVerdict::build_failure(e)), Vec::new()),
                Err(payload) => (Err(Panicked::caught(payload)), Vec::new()),
            }
        }
    }
}
