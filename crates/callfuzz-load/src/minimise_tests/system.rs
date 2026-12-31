//! A system under test of a known fault, and the generator whose calls cross
//! it on a simulated network, each run of it on a paused clock of its own.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::decision::test_adapter::{reject, route_to};
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use call::features::MaxDurationAnchor;
use callfuzz::out::{MESSAGE_LOG, RECORDS};
use callfuzz::rerun::{Generator, Refused, GENERATOR};
use layer_harness::TransportKind;
use loadgen::app::{parse_from, Product, RunLayout};
use loadgen::outcome::{MessageLog, OutcomeSink};
use loadgen::{
    CallConfig, CallTuning, Correlation, Driver, DriverCfg, EgressPolicy, EndpointSpec, MixEntry,
    MuxCore, MuxTransport, Reporter, ReporterCfg, Role, ScenarioInputs,
};
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_message::sniff;
use sip_net_testkit::{Fate, SendFate, SimulatedSignalingNetwork};
use tokio::time::Instant;

use crate::cells::CELL_ID;
use crate::product::Fuzzed;

/// What is wrong with the system the calls cross.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    None,
    /// It refuses an INVITE that offers a video stream.
    RefusesVideo,
    /// It ends a call past this many messages taken.
    Messages(u64),
    /// It hangs up this long after the answer.
    HangsUpAfter(Duration),
    /// It never sees an INFO.
    NoInfo,
    /// It never sees a re-INVITE.
    NoReinvite,
    /// It never sees an INFO nor a re-INVITE.
    NoInfoNoReinvite,
    /// The callee it relayed an INFO to never sees its BYE.
    NoByeAfterInfo,
    /// It never sees a BYE sent this long after the answer.
    NoByeAfter(Duration),
}

/// Held far past the end of a run, so that its sender is told of no loss.
const NEVER: Fate = Fate::Late(Duration::from_secs(1_000_000));

/// What became of a call, as the network saw it.
#[derive(Default)]
struct Seen {
    answered: Option<Instant>,
    info: bool,
}

/// What the network does to each datagram so that the system shows `fault`.
fn fate_of(fault: Fault) -> SendFate {
    let calls = Mutex::new(HashMap::<String, Seen>::new());
    Arc::new(move |_: SocketAddr, dst: SocketAddr, raw: &[u8]| {
        let mut calls = calls.lock().unwrap();
        let seen = calls.entry(sniff::call_id(raw).unwrap_or_default()).or_default();
        let method = sniff::req_method(raw).unwrap_or_default();
        let of_invite = sniff::cseq_method_token(raw).is_some_and(|m| m == "INVITE");
        if dst.port() == CALLER && of_invite && sniff::resp_status(raw) == Some(200) {
            seen.answered.get_or_insert_with(Instant::now);
        }
        let info = method == "INFO";
        seen.info |= info;
        if dst.port() != SYSTEM {
            let lost = fault == Fault::NoByeAfterInfo && method == "BYE" && seen.info;
            return if lost { NEVER } else { Fate::Deliver };
        }
        let to = sniff::header_value(raw, "To").unwrap_or_default();
        let reinvite = method == "INVITE" && to.contains("tag=");
        let past = |after| seen.answered.is_some_and(|at| at.elapsed() >= after);
        let unseen = match fault {
            Fault::NoInfo => info,
            Fault::NoReinvite => reinvite,
            Fault::NoInfoNoReinvite => info || reinvite,
            Fault::NoByeAfter(after) => method == "BYE" && past(after),
            _ => false,
        };
        if unseen {
            NEVER
        } else {
            Fate::Deliver
        }
    })
}

const RECV: Duration = Duration::from_secs(5);
const SYSTEM: u16 = 5060;
const CALLER: u16 = 6000;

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
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1).with_send_fate(fate_of(fault)));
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
pub(super) struct Simulated(pub Fault);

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
