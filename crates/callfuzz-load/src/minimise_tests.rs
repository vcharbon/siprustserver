//! A failing call reduced, its system one of a known fault: the cause named is
//! that fault's.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{reject, route_to};
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use call::features::MaxDurationAnchor;
use callfuzz::out::{judge, parse_seed, read_log, RunFiles, MESSAGE_LOG, RECORDS};
use callfuzz::rerun::{self, Generator, Options, Refused, GENERATOR};
use layer_harness::TransportKind;
use loadgen::app::{parse_from, Product, RunLayout};
use loadgen::outcome::{MessageLog, OutcomeSink};
use loadgen::{
    CallConfig, CallTuning, Correlation, Driver, DriverCfg, EgressPolicy, EndpointSpec, MixEntry,
    MuxCore, MuxTransport, Reporter, ReporterCfg, Role, ScenarioInputs,
};
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::cells::CELL_ID;
use crate::product::Fuzzed;

/// What is wrong with the system the calls cross.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// It refuses an INVITE that offers a video stream.
    RefusesVideo,
    /// It ends a call past this many messages taken.
    Messages(u64),
    /// It hangs up this long after the answer.
    HangsUpAfter(Duration),
}

const RECV: Duration = Duration::from_secs(5);

fn at(port: u16) -> std::net::SocketAddr {
    ([127, 0, 0, 1], port).into()
}

async fn system(h: &Harness, fault: Fault) -> B2buaSut {
    let decision = ScriptedDecisionEngine::builder().fallback(move |request| {
        let offer = String::from_utf8_lossy(request.sip_body.as_deref().unwrap_or_default());
        if fault == Fault::RefusesVideo && offer.contains("m=video") {
            return reject(488, "Not Acceptable Here");
        }
        let mut route = route_to("127.0.0.1", 6001);
        if let Fault::HangsUpAfter(after) = fault {
            route.features.platform.max_duration_ms = after.as_millis() as i64;
            route.features.platform.max_duration_anchor = MaxDurationAnchor::Answer;
        }
        NewCallResponse::Route(route)
    });
    B2buaSut::builder(Arc::new(decision.build()))
        .tune(move |config| {
            config.relay_headers = vec!["X-Loadgen-Id".into()];
            if let Fault::Messages(bound) = fault {
                config.max_messages_per_call = bound;
            }
        })
        .start(h, "b2bua", "127.0.0.1:5060")
        .await
}

/// The load generator with `args`, its calls crossing a system with `fault`
/// on a simulated network, everything it writes under `dir`.
async fn generated(fault: Fault, args: &[String], dir: &Path) {
    let product = Fuzzed::default();
    let line = std::iter::once("callfuzz-loadgen").chain(args.iter().map(String::as_str));
    let (flags, args) = parse_from(&product, line).expect("the command line parses");
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let clock = Clock::test_at(0);
    let (kind, net) = (TransportKind::Fake, fabric.clone());
    let h = Harness::with_network_and_clock("minimise", net, clock.clone(), kind, RECV);
    h.disarm_cseq_gate();
    let sut = system(&h, fault).await;
    let correlation = Correlation::header("X-Loadgen-Id");
    let callee = |port| EndpointSpec { addr: at(port), role: Role::Callee };
    let specs =
        vec![EndpointSpec { addr: at(6000), role: Role::Caller }, callee(6001), callee(6002)];
    let core = MuxCore::bind_on(&*fabric, specs, correlation.clone(), 256, 8, RECV, clock.clone());
    let transport = MuxTransport {
        core: core.await.unwrap(),
        uac_addr: at(6000),
        uas_addr: at(6001),
        refer_addr: at(6002),
        correlation,
        recv_timeout: RECV,
        clock,
    };
    let roles = [("alice", 6000), ("bob", 6001), ("lb", 5060)];
    let endpoint = e2e_model::EndpointConfig {
        schema: None,
        infra_shape: "simulated".into(),
        roles: roles.map(|(role, port)| (role.to_string(), at(port))).into(),
        recv_timeout_ms: 5000,
        egress: None,
    };
    let layout = RunLayout { endpoint: &endpoint, lossy: false, echoes: false };
    let registry = product.registry(&flags, &layout).unwrap();
    let mix = MixEntry::by_id(&registry, CELL_ID, &ScenarioInputs::default(), 1.0).unwrap();
    let log = MessageLog::open(&dir.join(MESSAGE_LOG)).unwrap().whole();
    let sink = OutcomeSink::new("run", "loadgen", "main", &dir.join(RECORDS), None).unwrap();
    let sink = Arc::new(sink.with_message_log(log));
    let reporter = Reporter::new(ReporterCfg { sample_cap: 1, background_record_every: 1 });
    Driver::new(
        placed(args.cps, args.duration),
        vec![mix],
        Arc::new(reporter),
        Arc::new(transport),
    )
    .with_outcomes(sink.clone())
    .run()
    .await;
    sink.close();
    h.advance(Duration::from_secs(40)).await;
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    callfuzz::write_draws(&dir.join(callfuzz::DRAWS), &callfuzz::take_drawn()).unwrap();
}

fn placed(cps: f64, seconds: u64) -> DriverCfg {
    let call = CallConfig {
        via: at(5060),
        egress: EgressPolicy::Transparent,
        options_hold: Duration::ZERO,
        options_cadence: Duration::from_secs(1),
        ring_delay: Duration::ZERO,
        talk_time: Duration::ZERO,
        reinvite_gap: Duration::ZERO,
        long_hold: Duration::ZERO,
        teardown_quiesce: Duration::from_millis(250),
        final_wait: None,
    };
    DriverCfg {
        cps,
        duration: Duration::from_secs(seconds),
        max_in_flight: 16,
        seed: 7,
        call,
        default_tuning: CallTuning { retransmit: true, ..CallTuning::default() },
        tuning: Default::default(),
        overload_reject: None,
    }
}

/// The generator of the calls of one test, in this process: each run of it on
/// a paused clock of its own, against a system with the fault.
struct Simulated(Fault);

impl Generator for Simulated {
    fn program(&self) -> &Path {
        Path::new(GENERATOR)
    }

    fn run(&self, args: &[String], dir: &Path) -> Result<(), Refused> {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = runtime.enable_all().start_paused(true).build();
        runtime.map_err(|e| Refused::Io(e.to_string()))?.block_on(generated(self.0, args, dir));
        Ok(())
    }
}

const PLAIN: &str = "by=caller,early=none,then=bye,win=sole,1xx=plain,end=caller-bye,talk=short";

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_string).collect()
}

/// A judged run of twenty calls of `cells` and of `flags`, against a system
/// with `fault`, in a new directory.
fn run(name: &str, fault: Fault, cells: &str, flags: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("minimise-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let common = "--target 127.0.0.1:5060 --fuzz-black-box --scenario fz_cell=1 --cps 10 \
                  --duration 2 --fuzz-cells";
    let args = words(&format!("{common} {cells} {flags}"));
    Simulated(fault).run(&args, &dir).unwrap();
    let command = [&[GENERATOR.to_string()][..], &args].concat();
    let meta = serde_json::json!({"commandLine": command, "target": "127.0.0.1:5060", "cps": 10});
    let report = serde_json::json!({ "meta": meta });
    std::fs::write(dir.join("load-result.json"), report.to_string()).unwrap();
    judge(&dir, None).unwrap();
    dir
}

/// What the reduction of the first failing call of such a run says, its lines
/// first told to stderr. Each command it prints for the reader is placed: all
/// three calls of it fail as the call did.
fn reduced(name: &str, fault: Fault, cells: &str, flags: &str) -> Vec<String> {
    let dir = run(name, fault, cells, flags);
    let first = RunFiles::load(&dir).unwrap().findings.swap_remove(0);
    let seed = parse_seed(first.seed.as_deref().unwrap()).unwrap();
    let mut said = Vec::new();
    let mut say = |line: String| {
        eprintln!("{line}");
        said.push(line);
    };
    let system = Simulated(fault);
    rerun::minimise(&system, &dir, seed, &Options::default(), &mut say).unwrap();
    let replays: Vec<String> = said.iter().filter(|l| l.contains(" replay ")).cloned().collect();
    assert!(!replays.is_empty());
    for replay in replays {
        let replay = replay.replace('\'', "");
        let options: Vec<&str> = replay.split_whitespace().skip(4).collect();
        let options = Options::parse(&options).unwrap();
        let mut again = Vec::new();
        rerun::replay(&system, &dir, seed, &options, &mut |line| again.push(line)).unwrap();
        let so = format!("{}\t3 of 3", first.sig);
        assert!(again.iter().any(|line| line.starts_with(&so)), "{replay}: {again:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
    said
}

/// The line `needs:`, and the one after it.
fn needs(said: &[String]) -> (&str, &str) {
    let at = said.iter().position(|line| line.starts_with("needs: ")).unwrap();
    (&said[at], &said[at + 1])
}

/// A system that bounds the messages of a call fails a forked one of reliable
/// ringing, and a plain one of as many messages so too.
#[test]
fn a_bound_on_the_messages_of_a_call_is_named_by_their_count() {
    let cells =
        "by=caller,early=none,then=bye,win=later-fork,1xx=reliable,end=caller-bye,talk=short";
    let said = reduced("bound", Fault::Messages(5), cells, "--fuzz-only none");
    let (needs, _) = needs(&said);
    assert!(needs.starts_with("needs: nothing it drew: a plain call of "), "{needs}");
    assert!(needs.ends_with(" messages fails so"), "{needs}");
}

/// A system that hangs up 2 s after the answer fails a call whose ACK is held,
/// and a plain one held as long so too.
#[test]
fn a_hang_up_after_a_while_is_named_by_the_length_of_the_call() {
    let cut = Fault::HangsUpAfter(Duration::from_secs(2));
    let said = reduced("cut", cut, PLAIN, "--fuzz-rate ack-hold=100 --fuzz-only ack-hold");
    let (needs, _) = needs(&said);
    assert!(needs.starts_with("needs: nothing it drew: a plain call held 2."), "{needs}");
    assert!(needs.ends_with(" s fails so"), "{needs}");
}

/// A system that refuses a video stream fails no plain call, however long or
/// of how many messages: the word drawn stays, and what was tried is told.
#[test]
fn a_cause_that_a_word_draws_stays_that_word() {
    let video = "--fuzz-rate video=100 --fuzz-only video --fuzz-only ack-hold";
    let said = reduced("video", Fault::RefusesVideo, PLAIN, video);
    let (needs, tried) = needs(&said);
    assert!(needs.starts_with("needs: video(alice)"), "{needs}");
    assert!(tried.starts_with("tried in their place: a plain call"), "{tried}");
    assert!(tried.contains("failed so in 0 of 3"), "{tried}");
}

/// A call drawn out passes a sound system, as long and of as many messages as
/// stated.
#[test]
fn a_call_drawn_out_is_as_long_and_of_as_many_messages_as_stated() {
    let measured = |name, by: &str| {
        let dir = run(name, Fault::None, PLAIN, &format!("--fuzz-only none {by}"));
        assert_eq!(judge(&dir, None).unwrap().failed, 0);
        let log = std::fs::File::open(dir.join(MESSAGE_LOG)).unwrap();
        let calls = read_log(std::io::BufReader::new(log)).unwrap().calls;
        std::fs::remove_dir_all(&dir).unwrap();
        let call = calls.into_values().next().unwrap();
        (call.last().unwrap().t_ms - call[0].t_ms, call.len())
    };
    let (plain_ms, plain) = measured("plain", "");
    let (ms, messages) =
        measured("out", "--fuzz-stretch ring-ms=8000,talk-ms=12000,rings=4,infos=3");
    assert_eq!(messages, plain + 4 * 2 + 3 * 4);
    assert!(plain_ms < 2000 && (20_000..21_000).contains(&ms), "{plain_ms} ms, then {ms} ms");
}
