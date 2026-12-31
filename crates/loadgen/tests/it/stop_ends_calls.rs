//! Every call in flight at a run's stop ends on the wire, on both its sides:
//! a ringing one by the CANCEL, its 200 and the INVITE's 487 (RFC 3261 §9.2),
//! an answered one whose caller owes its ACK by that ACK then a BYE (§15).
//! The system under test holds none of them once the run returned.

use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::settle_until;
use callfuzz::out::read_log;
use e2e_model::{ScenarioInputs, ShapeRegistry};
use loadgen::outcome::{MessageLog, OutcomeSink};
use loadgen::{CallTuning, Driver, MixEntry, Reporter, ReporterCfg, STOP_BOUND};
use scenario_harness::actor::{ActorCall, ActorScenario};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::StepError;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::parser::custom::CustomParser;
use sip_message::serializer::serialize;
use sip_message::{DelayedAutomatic, SipMessage, SipParser, SipRequest};
use sip_net::{BindUdpOpts, SignalingNetwork};

use crate::fake_rig::{addr, cfg, setup_fake_net};

/// When the run is stopped: five calls are placed by then, the last 200 ms before.
const STOP_AT: Duration = Duration::from_millis(2200);

/// How long the late system keeps an INVITE without a provisional.
const LATE_TRYING: Duration = Duration::from_millis(1500);

/// A basic call whose caller treats its ACK as `ack` says.
struct AckTreated {
    basic: Arc<dyn ActorScenario>,
    ack: Option<DelayedAutomatic>,
}

impl ActorScenario for AckTreated {
    fn id(&self) -> ScenarioId {
        "ack_treated"
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let mut call = self.basic.build(env)?;
        call.actors[0].delayed.extend(self.ack);
        Ok(call)
    }
}

/// What a party sent (`>`) and received (`<`), in order.
type Side = Vec<String>;

/// What a stopped run left: each call's caller side and callee side, and the
/// calls the system still held as the run returned.
struct Stopped {
    calls: Vec<(Side, Side)>,
    held: usize,
    after: Duration,
}

/// `raw` in one word: its method, or its status and its CSeq method.
fn word(raw: &[u8]) -> String {
    let message = CustomParser::new().parse(raw).expect("a SIP message");
    match message {
        SipMessage::Request(r) => r.method().to_string(),
        SipMessage::Response(r) => format!("{} {}", r.status(), r.cseq().method()),
    }
}

/// An hour of calls at 2 cps, stopped at [`STOP_AT`], each rung for `ring`
/// and its caller's ACK treated as `ack`; toward the late system at `base +
/// 9` where `late`, else toward the rig's own.
async fn stopped_run(
    base: u16,
    ring: Duration,
    ack: Option<DelayedAutomatic>,
    late: bool,
) -> Stopped {
    let (h, b2bua, core, transport, sim) = setup_fake_net(base).await;
    let dir = std::env::temp_dir().join(format!("loadgen-stop-ends-{base}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let messages_file = dir.join("messages.jsonl");
    let log = MessageLog::whole(MessageLog::open(&messages_file).unwrap());
    let sink = OutcomeSink::new("run-1", "loadgen", "main", &dir.join("records.jsonl"), None);
    let sink = Arc::new(sink.unwrap().with_message_log(log));
    let reporter =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 1 }));
    let via = if late { addr(base + 9) } else { b2bua.addr };
    if late {
        let peer = sim.bind_udp(BindUdpOpts::new(via, 64)).await.expect("the late system binds");
        tokio::spawn(late_system(Arc::from(peer)));
    }
    let mut c = cfg(via, 2.0, 3600, 64, 0x570C);
    c.call.ring_delay = ring;
    c.call.talk_time = Duration::from_secs(3600);
    c.default_tuning = CallTuning { retransmit: true, ..CallTuning::default() };
    let basic = ShapeRegistry::with_defaults()
        .load_scenario("basic_call", &ScenarioInputs::default())
        .expect("the basic call's load body");
    let body: Arc<dyn ActorScenario> = Arc::new(AckTreated { basic, ack });
    let driver = Driver::new(c, vec![MixEntry::from((body, 1.0))], reporter, transport)
        .with_outcomes(sink.clone());
    let stop = driver.stop_handle();
    tokio::spawn(async move {
        tokio::time::sleep(STOP_AT).await;
        stop.stop();
    });
    let started = tokio::time::Instant::now();
    driver.run().await;
    let after = started.elapsed() - STOP_AT;
    let held = b2bua.active_calls();
    sink.close();
    let log = std::fs::read_to_string(&messages_file).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let side = |datagrams: &[callfuzz::out::Datagram], own| {
        let of = datagrams.iter().filter(|d| d.src == own || d.dst == own);
        of.map(|d| format!("{}{}", if d.src == own { '>' } else { '<' }, word(&d.raw))).collect()
    };
    let calls = read_log(log.as_bytes()).expect("the log reads back").calls;
    let calls = calls
        .values()
        .map(|datagrams| (side(datagrams, addr(base)), side(datagrams, addr(base + 1))))
        .collect();
    settle_until(|| core.registry_size() == 0).await;
    h.advance(Duration::from_secs(40)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    Stopped { calls, held, after }
}

/// A system that rings nobody: each INVITE draws its 100 [`LATE_TRYING`]
/// late, its CANCEL a 200 and the INVITE a 487.
async fn late_system(peer: Arc<dyn sip_net::UdpEndpoint>) {
    let answer = |r: &SipRequest, status, reason| {
        let opts = GenerateResponseOpts { to_tag: Some("late".into()), ..Default::default() };
        serialize(&SipMessage::Response(generate_response(r, status, reason, &opts).unwrap()))
    };
    let mut invites = std::collections::HashMap::new();
    while let Some(packet) = peer.recv().await {
        let Ok(SipMessage::Request(r)) = CustomParser::new().parse(&packet.raw) else { continue };
        let call = r.call_id().to_string();
        match r.method().as_str() {
            "INVITE" if !invites.contains_key(&call) => {
                let (peer, trying) = (peer.clone(), answer(&r, 100, "Trying"));
                tokio::spawn(async move {
                    tokio::time::sleep(LATE_TRYING).await;
                    let _ = peer.send_to(&trying, packet.src).await;
                });
                invites.insert(call, r);
            }
            "CANCEL" => {
                let _ = peer.send_to(&answer(&r, 200, "OK"), packet.src).await;
                let ended = answer(&invites[&call], 487, "Request Terminated");
                let _ = peer.send_to(&ended, packet.src).await;
            }
            _ => {}
        }
    }
}

/// Where `side` holds `word` first.
fn at(side: &Side, word: &str) -> usize {
    side.iter().position(|w| w == word).unwrap_or_else(|| panic!("no {word:?} in {side:?}"))
}

/// The words `side` holds are in this order.
fn in_order(side: &Side, words: &[&str]) {
    let places: Vec<usize> = words.iter().map(|word| at(side, word)).collect();
    assert!(places.is_sorted(), "{words:?} out of order in {side:?}");
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_ringing_call_ends_by_487_on_both_its_sides() {
    let run = stopped_run(8340, Duration::from_secs(3600), None, false).await;
    assert_eq!(run.calls.len(), 5, "no call is placed past the stop");
    for (caller, callee) in &run.calls {
        in_order(callee, &["<INVITE", "<CANCEL", ">200 CANCEL", ">487 INVITE", "<ACK"]);
        in_order(caller, &[">INVITE", ">CANCEL", "<487 INVITE", ">ACK"]);
    }
    assert_eq!(run.held, 0, "the system holds no call once the run returned");
    assert!(run.after < Duration::from_secs(2), "ended {:?} after its stop", run.after);
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn an_answered_call_whose_ack_is_held_is_acked_then_hung_up() {
    answered_call_ends(8350, DelayedAutomatic::ack_after(60_000)).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn an_answered_call_whose_ack_is_withheld_is_acked_then_hung_up() {
    answered_call_ends(8360, DelayedAutomatic::establishing_ack_withheld()).await;
}

async fn answered_call_ends(base: u16, ack: DelayedAutomatic) {
    let run = stopped_run(base, Duration::ZERO, Some(ack), false).await;
    assert_eq!(run.calls.len(), 5, "no call is placed past the stop");
    for (caller, callee) in &run.calls {
        in_order(caller, &["<200 INVITE", ">ACK", ">BYE", "<200 BYE"]);
        in_order(callee, &[">200 INVITE", "<ACK", "<BYE", ">200 BYE"]);
        assert!(!caller.contains(&">CANCEL".to_string()), "{caller:?}");
    }
    assert_eq!(run.held, 0, "the system holds no call once the run returned");
    assert!(run.after < Duration::from_secs(2), "ended {:?} after its stop", run.after);
}

/// RFC 3261 §9.1: a CANCEL waits for the INVITE's first provisional, here
/// one that comes well after the stop.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_call_with_no_provisional_yet_is_cancelled_once_one_comes() {
    let run = stopped_run(8370, Duration::ZERO, None, true).await;
    assert_eq!(run.calls.len(), 5, "no call is placed past the stop");
    for (caller, _) in &run.calls {
        in_order(caller, &[">INVITE", "<100 INVITE", ">CANCEL"]);
    }
    for (caller, _) in &run.calls {
        in_order(caller, &["<487 INVITE", ">ACK"]);
    }
    assert!(run.after < STOP_BOUND, "ended {:?} after its stop", run.after);
}
