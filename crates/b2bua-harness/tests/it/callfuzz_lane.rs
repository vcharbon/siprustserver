//! The seeded call-flow fuzzer (`callfuzz`) over the generated call shapes,
//! driven through the B2BUA's transparent relay on the paused clock. Each
//! call draws a compatible cell, then everything [`FuzzWrap`] draws: held
//! callees with forks, 100rel and provisional trains, a caller CANCEL,
//! jittered dwells, hostile headers, odd INFO bodies, the offer in the INVITE
//! or not, and descriptions framed in multipart bodies. Each party of an
//! answered call probes its dialog after the answer and after each episode
//! ([`generator::probed_plan`]): the peer's own 2xx must answer it. Every call is judged
//! as a cell is ([`super::call_shape_cells`]): its accepted ending, the RFC
//! audit, the SUT's per-turn model invariants, the leak and reap checks; and
//! no in-dialog request of a party may be refused in its peer's place
//! ([`unrelayed`]). `CALLFUZZ_SHAPE=failover` draws instead calls the B2BUA
//! moves to a second destination ([`shape`]), judged by
//! [`callfuzz::switched`] too. [`callfuzz::relayed_18x`] judges the 18x
//! the callees sent, by what the B2BUA was told to do with them.
//!
//! The fuzzer is random and runs only when asked: with `CALLFUZZ_CALLS`
//! unset the test returns at once. `CALLFUZZ_SEED` is the run seed (default
//! 1); `CALLFUZZ_FROM` the first call's index (default 0), so a campaign runs
//! as batches under the test timeout; `CALLFUZZ_CALL_SEED` replays one call;
//! `CALLFUZZ_ALL_CHARS=1` draws the all-chars values (`FuzzConfig::all_chars`);
//! `CALLFUZZ_<WORD>` states the percent rate of each dimension of
//! [`callfuzz::dims::TABLE`] (`CALLFUZZ_ORIGIN_BREAK`, `CALLFUZZ_STRAY_LATE`
//! …), its table default unless [`LANE_RATES`] states this lane's: a late copy
//! on 4 % of calls, a re-attempt on 5 %, a lost message on 10 %;
//! `CALLFUZZ_LOG_DRAWS=1` prints each call's draw and the finals its
//! re-attempt drew ([`reattempt`]). The audit waives the waivers each party's
//! declared deviations need, on this call alone.
//!
//! A call is its seed's alone ([`fuzz_one`]): on one build, under the same
//! rates, a replay sends the same datagrams at the same instants, and so does
//! the batch that drew the seed ([`replayed`]); only the finals of several
//! INVITEs still unanswered when their call is released may leave in another
//! order.
//!
//! The run writes `verdict.json`, `findings.jsonl`, `messages.jsonl` and
//! `TRIAGE.md` ([`callfuzz::out`]) under `CALLFUZZ_OUT`, or a directory of
//! its own per batch ([`output::run_dir`]), prints that directory on one
//! line, and fails when a call failed. Each finding names its call's seed,
//! draw and replay command ([`findings`]); `CALLFUZZ_MESSAGES=all` keeps
//! every call's datagrams, not the failing calls' alone.
//!
//! `CALLFUZZ_DROP` and `CALLFUZZ_LATE` (percent of datagrams, default 2) put
//! the call on a lossy network ([`faults`]),
//! [`EXCHANGE_FAULTS_MAX`](sip_message::exchange::EXCHANGE_FAULTS_MAX) faulted
//! copies per exchange at most; a call replays with its faults, which its
//! draw counts. The message a call loses by name (`CALLFUZZ_LOST_MESSAGE`,
//! [`callfuzz::lost_message`]) is one of them. A call one of whose requests a
//! later one overtook after a loss, refused 500 for it, may fail on that
//! request's transaction or its direct consequence on the request's leg; the
//! other nets judge it still ([`overtaken`]).
//!
//! `CALLFUZZ_ECHO` (percent of calls, default 5) makes one drawn party of the
//! cell an echo peer at a drawn pace ([`Harness::echo_party`]), with or
//! without the lossy network. The B2BUA drawing an echo peer's copies of one
//! message past [`ECHO_CAP`](scenario_harness::echo::ECHO_CAP) fails the call.
//! That alone judges a loop there: the limits on one interval's messages and
//! events, which the peer's repeats count toward, are out of their reach
//! ([`scene_on`]).
//! `CALLFUZZ_CLEAN=1` sets all three to 0 and refuses a rate stated beside it,
//! and loses no message unless `CALLFUZZ_LOST_MESSAGE` is stated; a seed a
//! clean run failed replays with it.

mod echoed;
mod faults;
mod findings;
mod identity;
mod lost;
mod output;
mod overtaken;
mod reattempt;
mod replayed;
mod shape;
mod strays;
mod switches;
mod unrelayed;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use b2bua_harness::{model_gate, settle_until, B2buaScene, B2BUA_PORT};
use callfuzz::out::{seed_text, Call, Datagram, Finding, Keep, Output, Run, Section};
use callfuzz::relayed_18x::{self, Relayed, Tolerated, RELAYED_18X};
use callfuzz::switched::{self, SWITCHED};
use callfuzz::{Dim, FuzzConfig, Rng};
use futures::FutureExt;
use layer_harness::Stamped;
use scenario_harness::actor::{run_built_actor_call, ActorScenario, ScenarioVerdict, UNSENT};
use scenario_harness::echo::ECHO_PACES;
use scenario_harness::panic_site;
use scenario_harness::realcall::CallCtx;
use scenario_harness::{Agent, Harness, SIMULATED_TRANSIT_DELAY_MS};
use sip_net_testkit::SignalingNetworkEvent;
use tokio::time::Instant;

use faults::{fate_of, Faults, Tally};
use findings::{CallFailure, CHECKS};
use shape::{Drawn, Family};

/// The echo peer call `seed` of `cell` draws on its own stream, `pct` times
/// in a hundred: one of the cell's parties and a pace.
fn echo_of(seed: u64, pct: u64, cell: &Drawn) -> Option<(&'static str, Duration)> {
    let mut rng = Rng::new(seed).fork("echo");
    rng.chance(pct).then(|| (*rng.pick(cell.echo_parties()), *rng.pick(&ECHO_PACES)))
}

/// The fault rate `name`, percent: `default` when unset, 0 on a clean run,
/// which refuses a rate stated beside it.
fn fault(name: &str, default: u64, clean: bool) -> u64 {
    match (knob(name), clean) {
        (Some(_), true) => panic!("{name} with CALLFUZZ_CLEAN=1: a clean run has no faults"),
        (None, true) => 0,
        (n, false) => n.unwrap_or(default),
    }
}

fn knob(name: &str) -> Option<u64> {
    let v = std::env::var(name).ok()?;
    let parsed = match v.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => v.parse(),
    };
    Some(parsed.unwrap_or_else(|_| panic!("{name}={v:?} is not a number")))
}

/// How far a call's judging went: its nets, the reap check, the RFC audit of
/// the finished call. Each stage runs the checks of [`CHECKS`] before it, the
/// last one, [`RELAYED_18X`], judged apart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Stage {
    #[default]
    Nets,
    Reaped,
    Audit,
}

impl Stage {
    /// The checks a call that reached this stage ran.
    fn judged(self) -> &'static [(Section, &'static str)] {
        match self {
            Stage::Nets => &CHECKS[..6],
            Stage::Reaped => &CHECKS[..7],
            Stage::Audit => &CHECKS[..8],
        }
    }
}

/// What a call's run leaves for its output whether or not it panics: the
/// stage it reached, the B2BUA's address and each party's.
#[derive(Default)]
struct Reached {
    stage: Cell<Stage>,
    sut: Cell<Option<SocketAddr>>,
    parties: RefCell<Vec<(SocketAddr, String)>>,
}

impl Reached {
    /// The wire `events` as the run's output takes it, none before the scene
    /// stood.
    fn datagrams(&self, events: &[Stamped<SignalingNetworkEvent>]) -> Vec<Datagram> {
        let Some(sut) = self.sut.get() else { return Vec::new() };
        let parties = self.parties.borrow();
        let parties: Vec<(SocketAddr, &str)> =
            parties.iter().map(|(a, n)| (*a, n.as_str())).collect();
        output::datagrams(&sip_net_testkit::to_sip_entries(events), sut, &parties)
    }

    /// What the B2BUA did with the 18x of the call `sent` of `cell`, none
    /// before the scene stood.
    fn relayed(&self, cell: &Drawn, sent: &[Datagram]) -> Relayed {
        let judge =
            |sut| relayed_18x::judge(sent, sut, SIMULATED_TRANSIT_DELAY_MS, cell.asked_18x());
        self.sut.get().map(judge).unwrap_or_default()
    }
}

/// The scene of `cell` on `net`. With an echo party (`echoes`) both limits on what
/// the B2BUA's call takes in one interval are its lifetime cap, and
/// [`ECHO_CAP`](scenario_harness::echo::ECHO_CAP), the bound on the echoes of
/// one message, judges a loop; without one it is the default.
async fn scene_on(cell: &Drawn, net: Harness, echoes: bool) -> (B2buaScene, Agent) {
    cell.scene(net, move |config| {
        if echoes {
            config.max_messages_per_call = config.max_messages_per_call_lifetime;
            config.max_events_per_call = config.max_messages_per_call_lifetime;
        }
    })
    .await
}

/// Drive the call of `token` to its end and run every net over it, the
/// caller's identity on every leg included ([`identity::kept`]); nets that
/// fail panic with their findings ([`CallFailure`]), the model invariant a
/// SUT turn broke among them and the raw audit of the wire on the scenario's.
/// The call's goals and endings read the datagrams the fabric loses
/// ([`Harness::note_losses`]). A scenario that failed on an overtaken
/// request's 500 or its direct consequence on that request's leg
/// ([`overtaken::excuses`]) fails no further than the nets after it say, and
/// what its plan waives past that point may match nothing. A call the B2BUA
/// moved to a second destination is judged by [`switched`] too. A call its nets pass is reaped,
/// then its RFC audit gates, as `B2buaScene::finish` runs them, each stage
/// noted in `reached`.
async fn run_call(config: FuzzConfig, token: &str, cell: Drawn, net: Harness, reached: &Reached) {
    let wrap = cell.wrap(config.seed_of(token), config);
    let since = model_gate::Mark::now();
    let (scene, third) = scene_on(&cell, net, config.echoes).await;
    scene.h.quiet_failure_dump();
    assert_eq!(scene.b2bua.addr.port(), B2BUA_PORT, "the fault model reads this port as the SUT");
    reached.sut.set(Some(scene.b2bua.addr));
    *reached.parties.borrow_mut() =
        [&scene.alice, &scene.bob, &third].map(|p| (p.addr(), p.name().to_string())).into();
    let env = cell.env(&scene, &third, token);
    let mut waivers = Vec::new();
    let verdict = match wrap.build(&env) {
        Ok(call) => {
            waivers = call.waivers();
            let ctx = CallCtx::new();
            scene.h.note_losses(ctx.loss_notes(), &scene.alice, &[&scene.bob, &third]);
            let verdict = run_built_actor_call(call, &env, &ctx).await;
            for unsent in ctx.notes().iter().filter(|n| n.starts_with(UNSENT)) {
                eprintln!("[callfuzz {token}] {unsent}");
            }
            verdict
        }
        Err(cause) => ScenarioVerdict::build_failure(cause),
    };
    let broken = model_gate::first_violation(since);
    let mut failed: Vec<Finding> =
        broken.iter().map(|b| findings::model(b.lines().next().unwrap_or_default())).collect();
    let events = scene.h.recording().channel().snapshot();
    let overtaken = overtaken::overtaken_requests(&events);
    let cut_short = matches!(verdict, ScenarioVerdict::Failure { .. });
    for waiver in waivers {
        scene.h.waive(if cut_short { waiver.conditional() } else { waiver });
    }
    if let ScenarioVerdict::Failure { at, cause } = verdict {
        let party = |role: &str| {
            [&scene.alice, &scene.bob, &third]
                .into_iter()
                .find(|p| p.name() == role)
                .map(|p| p.addr())
        };
        if broken.is_some() || !overtaken::excuses(&overtaken, &at, &cause, party) {
            let audit =
                raw_audit(sip_net_testkit::evaluate_rfc_findings(&events), scene.b2bua.addr);
            failed.push(findings::scenario(&at, &cause, &audit));
        } else {
            let seed = config.seed_of(token);
            eprintln!(
                "[callfuzz {token}] seed {seed:#018x} overtaken, its 500 met at {at}: {cause:?}"
            );
        }
    }
    let callee = scene.bob.addr();
    let kept = match cell {
        Drawn::Cell(_) => identity::kept(&events, scene.b2bua.addr, &[callee], Some(third.addr())),
        Drawn::Failover(..) => {
            identity::kept(&events, scene.b2bua.addr, &[callee, third.addr()], None)
        }
    };
    failed.extend(kept.err().map(findings::identity));
    let drawn =
        callfuzz::drawn().lock().unwrap_or_else(PoisonError::into_inner).get(token).cloned();
    let refused = unrelayed::refused(
        &events,
        scene.b2bua.addr,
        scene.alice.addr(),
        drawn.as_ref(),
        &overtaken,
    );
    if let Some(u) = refused {
        let parties = reached.parties.borrow();
        let name = parties.iter().find(|(a, _)| *a == u.party).map_or("?", |(_, n)| n.as_str());
        failed.push(findings::unrelayed(name, &u));
    }
    if let Some(line) =
        reattempt::line(&events, scene.b2bua.addr, callee).filter(|_| config.log_draws)
    {
        eprintln!("[callfuzz {token}] {line}");
    }
    for (party, tally) in scene.h.end_echoes() {
        eprintln!("[callfuzz {token}] {party} echoed {} times", tally.echoes);
        if let Some(message) = tally.overrun {
            failed.push(findings::echo(&party, message));
        }
    }
    failed.extend(switched::breaches(&reached.datagrams(&events)));
    if !failed.is_empty() {
        std::panic::panic_any(CallFailure(failed));
    }
    reached.stage.set(Stage::Reaped);
    let given_up = Instant::now() + cell.gives_up_after();
    scene.h.serve_parties_until(|| scene.b2bua.is_released()).await;
    while !scene.b2bua.is_released() && Instant::now() < given_up {
        scene.h.serve_parties_until(|| scene.b2bua.is_released()).await;
    }
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.b2bua.assert_fully_reaped();
    reached.stage.set(Stage::Audit);
    let report = scene.h.finish().await;
    assert!(report.passed(), "the RFC audit failed");
}

/// The gating RFC findings of a failed call's wire, before losses explain any
/// (the scene is not finished), a rule that
/// gates the system under test charged to the B2BUA at `b2bua` included: a
/// suffix naming each rule and its charged party, empty when there are none.
fn raw_audit(findings: Vec<sip_net_testkit::RfcFinding>, b2bua: SocketAddr) -> String {
    let b2bua = b2bua.to_string();
    let gates = |f: &sip_net_testkit::RfcFinding| {
        !f.advisory
            || (f.charged.as_deref() == Some(b2bua.as_str())
                && sip_net_testkit::rfc_rule_gates_sut(&f.rule))
    };
    let findings: Vec<String> = findings
        .into_iter()
        .filter(gates)
        .take(6)
        .map(|f| format!("{} charged={}", f.rule, f.charged.as_deref().unwrap_or("?")))
        .collect();
    match findings.is_empty() {
        true => String::new(),
        false => format!("; raw audit: {}", findings.join(", ")),
    }
}

/// One fuzzed call as the run's output takes it: the stage its judging
/// reached, its findings (each naming the call), the 18x it owed the caller
/// and those only the run's share fails for, its datagrams and what it was
/// drawn as.
struct Judged {
    stage: Stage,
    findings: Vec<Finding>,
    owed_18x: u64,
    tolerated: Tolerated,
    call: Call,
    draw: String,
}

/// The findings of a call whose run panicked with `payload` at `stage`: its
/// nets' own, or the one the panic's text names. Called on the thread that
/// caught the panic, before any await, so a panic's site reads.
fn panic_findings(payload: Box<dyn std::any::Any + Send>, stage: Stage) -> Vec<Finding> {
    let payload = match payload.downcast::<CallFailure>() {
        Ok(failure) => return failure.0,
        Err(other) => other,
    };
    let why = panic_site::message(&*payload).unwrap_or_default();
    let model = why.starts_with("model invariant ") || why.starts_with("model defect ");
    let finding = match stage {
        Stage::Nets => findings::panicked(&why, panic_site::site_of(&*payload)),
        Stage::Reaped if model => findings::model(why.lines().next().unwrap_or_default()),
        Stage::Reaped => findings::reaped(&why),
        Stage::Audit => findings::audit(&why),
    };
    vec![finding]
}

/// The paused current-thread runtime of the call of `seed`, its random source
/// seeded by it: every unbiased `select!` draws alike on every replay, and
/// the call's tasks die with it.
fn runtime_of(seed: u64) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .rng_seed(tokio::runtime::RngSeed::from_bytes(&seed.to_le_bytes()))
        .build()
        .expect("a paused runtime")
}

/// Run the call of `seed` on a runtime of its own ([`runtime_of`]), driven on
/// the calling thread, and judge it.
fn fuzz_one(family: Family, config: FuzzConfig, faults: Faults, echo: u64, seed: u64) -> Judged {
    let config = family.config(config);
    runtime_of(seed).block_on(Box::pin(fuzzed(family.draw(seed), config, faults, echo, seed)))
}

/// Run the call of `seed`, which drew `cell`, and judge it. Its token names
/// the seed, never its place in a run.
async fn fuzzed(cell: Drawn, config: FuzzConfig, faults: Faults, echo: u64, seed: u64) -> Judged {
    let token = format!("fz-{seed:016x}");
    let label = cell.to_string();
    let name = format!("callfuzz {token}");
    let tally = Arc::new(Tally::default());
    let lost = callfuzz::lost_message(seed, &config);
    let net = if faults.any() || lost.is_some() {
        let fate = fate_of(faults, lost, seed, tally.clone());
        Harness::with_transit_delay_and_send_fate(name, SIMULATED_TRANSIT_DELAY_MS, fate)
    } else {
        Harness::new(name)
    };
    let echoing = echo_of(seed, echo, &cell);
    if let Some((party, pace)) = echoing {
        net.echo_party(party, pace);
    }
    let recording = net.recording();
    let config = FuzzConfig {
        call_seed: Some(seed),
        replayed_call_id: true,
        echoes: echoing.is_some(),
        lossy: faults.any(),
        ..config
    };
    let reached = Reached::default();
    panic_site::install();
    let outcome =
        AssertUnwindSafe(run_call(config, &token, cell, net, &reached)).catch_unwind().await;
    let drawn = callfuzz::drawn().lock().unwrap_or_else(PoisonError::into_inner).remove(&token);
    let (call_id, desc) = drawn.map_or((token, String::new()), |d| (d.call_id, d.desc));
    let draw = desc
        + &tally.note()
        + &echoing
            .map(|(p, pace)| format!(" echo({p}, {}ms)", pace.as_millis()))
            .unwrap_or_default();
    let stage = reached.stage.get();
    let findings = outcome.err().map(|p| panic_findings(p, stage)).unwrap_or_default();
    let datagrams = reached.datagrams(&recording.channel().snapshot());
    let relayed = reached.relayed(&cell, &datagrams);
    let of_call = |f: Finding| Finding {
        shape: Some(label.clone()),
        seed: Some(seed_text(seed)),
        call_id: Some(call_id.clone()),
        draw: Some(draw.clone()),
        ..f
    };
    let findings = findings.into_iter().chain(relayed.breaches).map(of_call).collect();
    let Tolerated { owed, missing } = relayed.tolerated;
    let tolerated = Tolerated { owed, missing: missing.into_iter().map(of_call).collect() };
    let call = Call { seed: Some(seed), call_id, datagrams };
    Judged { stage, findings, owed_18x: relayed.owed, tolerated, call, draw }
}

/// The rates this lane draws apart from the table's defaults: a late copy and
/// a re-attempt, which the B2BUA's own receive path meets unabsorbed, and the
/// one lost message.
const LANE_RATES: [(Dim, u64); 3] = [(Dim::Copy, 4), (Dim::Reattempt, 5), (Dim::LostMessage, 10)];

/// How long the B2BUA remembers an ended call's identity: its resurrection
/// tombstone.
const IDENTITY_MEMORY: Duration =
    Duration::from_millis(b2bua::repl::RESURRECTION_TOMBSTONE_MS.unsigned_abs());

/// What this lane draws from `run_seed`: provisional trains, its own rates.
fn lane_config(run_seed: u64) -> FuzzConfig {
    let config = FuzzConfig {
        run_seed,
        train: true,
        identity_memory: IDENTITY_MEMORY,
        ..FuzzConfig::default()
    };
    LANE_RATES.into_iter().fold(config, |c, (dim, pct)| c.with(dim, pct))
}

/// `CALLFUZZ_CALLS` fuzzed calls, each through a fresh B2BUA, written as one
/// run's output.
#[test]
fn fuzzed_calls_through_the_b2bua() {
    let Some(calls) = knob("CALLFUZZ_CALLS") else { return };
    let family = Family::asked();
    let mut config = FuzzConfig {
        call_seed: knob("CALLFUZZ_CALL_SEED"),
        all_chars: knob("CALLFUZZ_ALL_CHARS") == Some(1),
        log_draws: knob("CALLFUZZ_LOG_DRAWS") == Some(1),
        ..lane_config(knob("CALLFUZZ_SEED").unwrap_or(1))
    };
    for row in &callfuzz::dims::TABLE {
        if let Some(pct) = knob(&row.dim.knob("CALLFUZZ_", "")) {
            config.rates.set(row.dim, pct);
        }
    }
    let clean = knob("CALLFUZZ_CLEAN") == Some(1);
    if clean && knob(&Dim::LostMessage.knob("CALLFUZZ_", "")).is_none() {
        config.rates.set(Dim::LostMessage, 0);
    }
    let calls = if config.call_seed.is_some() { 1 } else { calls };
    let from = knob("CALLFUZZ_FROM").unwrap_or(0);
    let faults =
        Faults { drop: fault("CALLFUZZ_DROP", 2, clean), late: fault("CALLFUZZ_LATE", 2, clean) };
    let echo = fault("CALLFUZZ_ECHO", 5, clean);
    let rates = BTreeMap::from([
        ("drop".to_string(), faults.drop),
        ("late".to_string(), faults.late),
        ("echo".to_string(), echo),
    ]);
    let run = Run {
        lane: "upstream".into(),
        seed: seed_text(config.run_seed),
        faults: if clean { BTreeMap::new() } else { rates },
        sut: Some(SocketAddr::from(([127, 0, 0, 1], B2BUA_PORT)).to_string()),
        asked: calls,
        placed: calls,
        ..Run::default()
    };
    let dir = output::run_dir(config.run_seed, from, calls, config.call_seed);
    let keep = match std::env::var("CALLFUZZ_MESSAGES").as_deref() {
        Ok("all") => Keep::All,
        _ => Keep::Failing,
    };
    let mut out = Output::new(&dir, run, output::commands(), keep);
    for (section, check) in CHECKS {
        out.judged(section, check, 0);
    }
    let wall = std::time::Instant::now();
    let (mut tolerated, mut ringing_kept) = (Tolerated::default(), Vec::new());
    for i in from..from + calls {
        let judged = fuzz_one(family, config, faults, echo, config.seed_of(&format!("fz-{i}")));
        let moved = switched::moved(&judged.call.datagrams);
        for (section, check) in judged.stage.judged() {
            if *check == SWITCHED && !moved {
                continue;
            }
            out.judged(*section, check, 1);
        }
        out.drawn(judged.call.seed.unwrap_or_default(), &judged.draw);
        for f in judged.findings {
            out.finding(f).expect("every finding is of a check of CHECKS");
        }
        out.judged(Section::BlackBox, RELAYED_18X, judged.owed_18x);
        let kept = !judged.tolerated.missing.is_empty();
        tolerated.add(judged.tolerated);
        if kept {
            ringing_kept.push(judged.call);
        } else {
            out.call(judged.call);
        }
    }
    if !clean {
        let line = tolerated.line();
        println!("callfuzz {line}");
        out.run().notes.push(line);
    }
    for f in tolerated.breaches(calls) {
        out.finding(f).expect("every finding is of a check of CHECKS");
    }
    ringing_kept.into_iter().for_each(|call| out.call(call));
    out.run().wall_s = wall.elapsed().as_secs_f64();
    let verdict = out.write().unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    println!(
        "callfuzz {}: {} of {calls} calls failed, files in {}",
        verdict.verdict,
        verdict.failed,
        dir.display()
    );
    assert_eq!(
        verdict.verdict,
        "PASS",
        "lane=upstream drop={}% late={}% echo={}%: {} of {calls} fuzzed calls failed: {}",
        faults.drop,
        faults.late,
        echo,
        verdict.failed,
        dir.join(callfuzz::out::TRIAGE).display()
    );
}
