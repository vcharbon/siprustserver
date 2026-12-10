//! The seeded call-flow fuzzer (`callfuzz`) over the generated call shapes,
//! driven through the B2BUA's transparent relay on the paused clock. Each
//! call draws a compatible cell, then everything [`FuzzWrap`] draws: held
//! callees with forks, 100rel and provisional trains, a caller CANCEL,
//! jittered dwells, hostile headers, odd INFO bodies, the offer in the INVITE
//! or not, and descriptions framed in multipart bodies. Each party of an
//! answered call probes its dialog after the answer and after each episode
//! ([`generator::probed_plan`]): the peer's own 2xx must answer it. Every call is judged
//! as a cell is ([`super::call_shape_cells`]): its accepted ending, the RFC
//! audit, the SUT's per-turn model invariants, the leak and reap checks.
//!
//! The fuzzer is random and runs only when asked: with `CALLFUZZ_CALLS`
//! unset the test returns at once. `CALLFUZZ_SEED` is the run seed (default
//! 1); `CALLFUZZ_FROM` the first call's index (default 0), so a campaign runs
//! as batches under the test timeout; `CALLFUZZ_CALL_SEED` replays one call;
//! `CALLFUZZ_ALL_CHARS=1` draws the all-chars values (`FuzzConfig::all_chars`);
//! `CALLFUZZ_ORIGIN_BREAK` is the percent of calls one party of which breaks
//! its own `o=` continuity (`FuzzConfig::origin_break_pct`, default 5);
//! `CALLFUZZ_CONTACT` the percent of parties whose Contact takes a drawn form
//! (`FuzzConfig::contact_pct`, default 30); `CALLFUZZ_TEL` the percent of
//! calls whose fields may take tel URIs (`FuzzConfig::tel_pct`, default 20);
//! `CALLFUZZ_STRAY` the percent of calls whose parties send strays
//! (`FuzzConfig::stray_pct`, default 10); `CALLFUZZ_COPY` the percent of
//! calls one party of which copies a message off the B2BUA's transaction
//! hold, on a run with no network fault only (`FuzzConfig::copy_pct`,
//! default 4); `CALLFUZZ_REATTEMPT` the percent of calls whose
//! caller re-attempts its INVITE on its Call-ID once the call ended, on such
//! a run only (`FuzzConfig::reattempt_pct`, default 5), each printing the
//! finals it drew ([`reattempt`]); `CALLFUZZ_LOG_DRAWS=1` prints each call's draw. The
//! audit waives each call's own waivers, its plan's and its draw's, on this
//! call alone. A failure names each failing call's seed and draw.
//!
//! `CALLFUZZ_DROP` and `CALLFUZZ_LATE` (percent of datagrams, default 2) put
//! the call on a lossy network ([`faults`]); a call replays with its faults,
//! which its draw counts. A call one of whose requests a later one overtook
//! after a loss, refused 500 for it, may fail on that request's transaction
//! or its direct consequence on the request's leg; the other nets judge it
//! still ([`overtaken`]).
//!
//! `CALLFUZZ_ECHO` (percent of calls, default 5) makes one drawn party of the
//! call an echo peer at a drawn pace ([`Harness::echo_party`]), with or
//! without the lossy network. The B2BUA drawing an echo peer's copies of one
//! message past [`ECHO_CAP`](scenario_harness::echo::ECHO_CAP) fails the call.
//! `CALLFUZZ_CLEAN=1` sets all three to 0 and refuses a rate stated beside it;
//! a seed a clean run failed replays with it.

mod faults;
mod identity;
mod overtaken;
mod reattempt;

use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use b2bua_harness::{model_gate, B2BUA_PORT};
use callfuzz::{FuzzConfig, FuzzWrap, Policy, Rng, CANCEL_ENDINGS};
use callshapes::generator;
use callshapes::shapes::default_binder;
use futures::FutureExt;
use scenario_harness::actor::{run_built_actor_call, ActorScenario, ScenarioVerdict, UNSENT};
use scenario_harness::echo::ECHO_PACES;
use scenario_harness::realcall::{CallCtx, CallEnv};
use scenario_harness::{Harness, SIMULATED_TRANSIT_DELAY_MS};

use faults::{fate_of, Faults, Tally};

/// The salt of the cell pick: a call's cell is drawn apart from its fuzz draw.
const CELL_SALT: u64 = 0xCE11_5A17_CE11_5A17;

/// The salt of the echo draw: whether a party of the call echoes, which, and
/// at what pace.
const ECHO_SALT: u64 = 0xEC40_5A17_EC40_5A17;

/// The parties an echo draw picks among.
const ECHO_PARTIES: [&str; 3] = ["alice", "bob", "charlie"];

/// The echo peer call `seed` draws, `pct` times in a hundred: its party and
/// pace.
fn echo_of(seed: u64, pct: u64) -> Option<(&'static str, std::time::Duration)> {
    let mut rng = Rng::new(seed ^ ECHO_SALT);
    rng.chance(pct).then(|| (*rng.pick(&ECHO_PARTIES), *rng.pick(&ECHO_PACES)))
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

/// The cell call `seed` draws among the compatible ones.
fn cell_of(seed: u64) -> generator::Cell {
    let cells: Vec<_> =
        generator::cells().into_iter().filter(|c| generator::compatible(c).is_ok()).collect();
    cells[Rng::new(seed ^ CELL_SALT).below(cells.len() as u64) as usize]
}

/// Drive the call of `token` to its end and run every net over it, the
/// caller's identity on every leg included ([`identity::kept`]); a failure
/// panics with why, naming the model invariant a SUT turn broke first. The
/// call's goals and endings read the datagrams the fabric loses
/// ([`Harness::note_losses`]). A scenario that failed on an overtaken
/// request's 500 or its direct consequence on that request's leg
/// ([`overtaken::excuses`]) fails no further than the nets after it say. A
/// transfer cell's parties hold their answers but never refuse, so only an
/// overtaking loss refuses its realign re-INVITE: the rollback that follows,
/// each party's dialog ended by a BYE, is such a consequence, accepted.
async fn run_call(config: FuzzConfig, token: &str, cell: generator::Cell, net: Harness) {
    let plan = generator::probed_plan(&cell, default_binder());
    let wrap = FuzzWrap {
        id: "fz_cell",
        inner: Arc::new(plan),
        policy: Policy {
            cancel_endings: Some(CANCEL_ENDINGS),
            callee_reliable: true,
            callee_roles: &["bob"],
        },
        config: FuzzConfig { refuse: cell.transfer == generator::Transferred::None, ..config },
    };
    let since = model_gate::Mark::now();
    let (scene, charlie) = super::call_shape_cells::refer_scene_on(net).await;
    assert_eq!(scene.b2bua.addr.port(), B2BUA_PORT, "the fault model reads this port as the SUT");
    let env = CallEnv::for_functional(
        &scene.alice,
        &scene.bob,
        Some(&charlie),
        scene.b2bua.addr,
        "X-Loadgen-Id",
        token,
    );
    let verdict = match wrap.build(&env) {
        Ok(call) => {
            call.waivers.iter().cloned().for_each(|w| scene.h.waive(w));
            let ctx = CallCtx::new();
            scene.h.note_losses(ctx.loss_notes(), &scene.alice, &[&scene.bob, &charlie]);
            let verdict = run_built_actor_call(call, &env, &ctx).await;
            for unsent in ctx.notes().iter().filter(|n| n.starts_with(UNSENT)) {
                eprintln!("[callfuzz {token}] {unsent}");
            }
            verdict
        }
        Err(cause) => ScenarioVerdict::build_failure(cause),
    };
    if let ScenarioVerdict::Failure { at, cause } = verdict {
        let broken = model_gate::first_violation(since)
            .map(|b| format!("red because {}; then ", b.lines().next().unwrap_or_default()));
        let events = scene.h.recording().channel().snapshot();
        let overtaken = overtaken::overtaken_requests(&events);
        let party = |role: &str| {
            [&scene.alice, &scene.bob, &charlie]
                .into_iter()
                .find(|p| p.name() == role)
                .map(|p| p.addr())
        };
        if broken.is_some() || !overtaken::excuses(&overtaken, &at, &cause, party) {
            let audit =
                raw_audit(sip_net_testkit::evaluate_rfc_findings(&events), scene.b2bua.addr);
            panic!("{}failed at {at}: {cause:?}{audit}", broken.unwrap_or_default());
        }
        let seed = config.seed_of(token);
        eprintln!("[callfuzz {token}] seed {seed:#018x} overtaken, its 500 met at {at}: {cause:?}");
    }
    let events = scene.h.recording().channel().snapshot();
    let (callee, transferee) = (scene.bob.addr(), charlie.addr());
    if let Err(why) = identity::kept(&events, scene.b2bua.addr, callee, transferee) {
        panic!("the caller's identity was not kept: {why}");
    }
    if let Some(line) = reattempt::line(&events, scene.b2bua.addr, callee) {
        eprintln!("[callfuzz {token}] {line}");
    }
    for (party, tally) in scene.h.end_echoes() {
        eprintln!("[callfuzz {token}] {party} echoed {} times", tally.echoes);
        if let Some(message) = tally.overrun {
            panic!("the B2BUA looped with the echo peer {party}: {message} drew past the cap");
        }
    }
    let report = scene.finish().await;
    assert!(report.passed(), "the RFC audit failed");
}

/// The gating RFC findings of a failed call's wire, before losses explain any
/// (the scene is not finished, so its failure dump stays armed), a rule that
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

/// Run call `i`; `Err` names its seed, cell, draw and the first line of why.
async fn fuzz_one(config: FuzzConfig, faults: Faults, echo: u64, i: u64) -> Result<(), String> {
    let token = format!("fz-{i}");
    let seed = config.seed_of(&token);
    let cell = cell_of(seed);
    let label = cell.to_string();
    let name = format!("callfuzz {token}");
    let tally = Arc::new(Tally::default());
    let net = if faults.any() {
        let fate = fate_of(faults, seed, tally.clone());
        Harness::with_transit_delay_and_send_fate(name, SIMULATED_TRANSIT_DELAY_MS, fate)
    } else {
        Harness::new(name)
    };
    let echoing = echo_of(seed, echo);
    if let Some((party, pace)) = echoing {
        net.echo_party(party, pace);
    }
    let outcome = AssertUnwindSafe(run_call(config, &token, cell, net)).catch_unwind().await;
    let draw = callfuzz::take_drawn()
        .into_values()
        .map(|d| format!("{d:?}"))
        .collect::<Vec<_>>()
        .join(" ")
        + &tally.note()
        + &echoing
            .map(|(p, pace)| format!(" echo({p}, {}ms)", pace.as_millis()))
            .unwrap_or_default();
    let Err(payload) = outcome else { return Ok(()) };
    let why = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default();
    let why = why.lines().next().unwrap_or_default();
    Err(format!("seed {seed:#018x} cell {label}: {why}\n    draw: {draw}"))
}

/// `CALLFUZZ_CALLS` fuzzed calls, each through a fresh B2BUA.
#[tokio::test(start_paused = true)]
async fn fuzzed_calls_through_the_b2bua() {
    let Some(calls) = knob("CALLFUZZ_CALLS") else { return };
    let config = FuzzConfig {
        run_seed: knob("CALLFUZZ_SEED").unwrap_or(1),
        call_seed: knob("CALLFUZZ_CALL_SEED"),
        train: true,
        all_chars: knob("CALLFUZZ_ALL_CHARS") == Some(1),
        origin_break_pct: knob("CALLFUZZ_ORIGIN_BREAK")
            .unwrap_or(FuzzConfig::default().origin_break_pct),
        contact_pct: knob("CALLFUZZ_CONTACT").unwrap_or(FuzzConfig::default().contact_pct),
        tel_pct: knob("CALLFUZZ_TEL").unwrap_or(FuzzConfig::default().tel_pct),
        stray_pct: knob("CALLFUZZ_STRAY").unwrap_or(FuzzConfig::default().stray_pct),
        copy_pct: knob("CALLFUZZ_COPY").unwrap_or(4),
        reattempt_pct: knob("CALLFUZZ_REATTEMPT").unwrap_or(5),
        log_draws: knob("CALLFUZZ_LOG_DRAWS") == Some(1),
        ..FuzzConfig::default()
    };
    let calls = if config.call_seed.is_some() { 1 } else { calls };
    let from = knob("CALLFUZZ_FROM").unwrap_or(0);
    let clean = knob("CALLFUZZ_CLEAN") == Some(1);
    let faults =
        Faults { drop: fault("CALLFUZZ_DROP", 2, clean), late: fault("CALLFUZZ_LATE", 2, clean) };
    let echo = fault("CALLFUZZ_ECHO", 5, clean);
    let lossy = faults.drop > 0 || faults.late > 0;
    let config = FuzzConfig { lossy, echoes: echo > 0, ..config };
    let mut failed = Vec::new();
    for i in from..from + calls {
        if let Err(why) = fuzz_one(config, faults, echo, i).await {
            failed.push(why);
        }
    }
    assert!(
        failed.is_empty(),
        "lane=upstream drop={}% late={}% echo={}%: {} of {calls} fuzzed calls failed:\n{}",
        faults.drop,
        faults.late,
        echo,
        failed.len(),
        failed.join("\n")
    );
}
