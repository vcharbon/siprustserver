//! A party that keeps answering an in-dialog `OPTIONS` once its dialog ended
//! (`answer_options_after_release`, a test peer departing from RFC 3261
//! §12.2.2 on purpose) still answers it `200` after the run's last call
//! ended, while the load generator lingers: the audit a SUT runs on a call it
//! still holds meets the answer the shape states, not silence.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::settle_until;
use e2e_model::{ScenarioInputs, ShapeRegistry};
use loadgen::{Driver, MixEntry, Reporter, ReporterCfg, ResultClass};
use scenario_harness::actor::{ActorCall, ActorScenario, Branch, Expect};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::StepError;
use sip_message::sniff::header_value;
use sip_net::{BindUdpOpts, SignalingNetwork};

use crate::fake_rig::{addr, cfg, setup_fake_net};

/// How long a released party keeps answering.
const HOLD: Duration = Duration::from_secs(3600);

/// A basic call whose every party answers an `OPTIONS` on its ended dialog;
/// with `fails`, the call expects a rejection, so its answer fails it and
/// the settlement releases it as a failed call.
struct AfterRelease {
    basic: Arc<dyn ActorScenario>,
    fails: bool,
}

impl ActorScenario for AfterRelease {
    fn id(&self) -> ScenarioId {
        "options_after_release"
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let mut call = self.basic.build(env)?;
        if self.fails {
            call.expect = Expect::one(Branch::rejected(486));
        }
        for actor in &call.actors {
            actor.agent.answer_options_after_release(HOLD);
        }
        Ok(call)
    }
}

/// An in-dialog `OPTIONS` on `call_id`, from `probe`.
fn options(call_id: &str, probe: SocketAddr) -> Vec<u8> {
    format!(
        "OPTIONS sip:party@127.0.0.1 SIP/2.0\r\n\
Via: SIP/2.0/UDP {probe};branch=z9hG4bK-audit-{n}\r\n\
Max-Forwards: 70\r\n\
From: <sip:sut@127.0.0.1>;tag=sut-tag\r\n\
To: <sip:party@127.0.0.1>;tag=party-tag\r\n\
Call-ID: {call_id}\r\n\
CSeq: 900 OPTIONS\r\n\
Content-Length: 0\r\n\r\n",
        n = call_id.len()
    )
    .into_bytes()
}

/// Every call's caller and callee dialog, ended, answers the SUT's audit
/// `200` ten minutes past the run, as a lingering generator does.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_released_party_answers_options_past_the_run() {
    answers_past_the_run(7790, false).await;
}

/// The same for recorded calls that failed: the recording layer's endpoints
/// pass the policy to the mux, and the settlement's release of a failed call
/// keeps what its parties answer after it.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_recorded_failed_call_s_party_answers_options_past_the_run() {
    answers_past_the_run(7800, true).await;
}

/// Calls whose parties answer past their end, every one recorded and
/// failing where `failed`, then an `OPTIONS` on each ended dialog.
async fn answers_past_the_run(base: u16, failed: bool) {
    let (h, b2bua, core, transport, sim) = setup_fake_net(base).await;
    let (sample_cap, background_record_every) = if failed { (8, 1) } else { (0, 0) };
    let reporter = Arc::new(Reporter::new(ReporterCfg { sample_cap, background_record_every }));
    let basic = ShapeRegistry::with_defaults()
        .load_scenario("basic_call", &ScenarioInputs::default())
        .expect("the basic call's load body");
    let body: Arc<dyn ActorScenario> = Arc::new(AfterRelease { basic, fails: failed });
    let mix = vec![MixEntry::from((body, 1.0))];
    Driver::new(cfg(b2bua.addr, 2.0, 1, 4, 0xA0D17), mix, reporter.clone(), transport.clone())
        .run()
        .await;
    settle_until(|| core.registry_size() == 0).await;
    let (total, ok) =
        (reporter.total_calls(), reporter.count("options_after_release", &ResultClass::Ok));
    assert!(total >= 2, "calls ran: {total}");
    assert_eq!(ok, if failed { 0 } else { total }, "{}", reporter.render_prometheus());
    h.advance(Duration::from_secs(600)).await;

    let entries = h.wire_entries();
    let mut dialogs: Vec<(String, SocketAddr)> = Vec::new();
    for e in entries.iter().filter(|e| e.raw.starts_with(b"INVITE ")) {
        let party = if e.from == transport.uac_addr {
            transport.uac_addr
        } else if e.to == transport.uas_addr {
            transport.uas_addr
        } else {
            continue;
        };
        let Some(call_id) = header_value(&e.raw, "Call-ID") else { continue };
        if !dialogs.iter().any(|(c, _)| *c == call_id) {
            dialogs.push((call_id, party));
        }
    }
    let callers = dialogs.iter().filter(|(_, a)| *a == transport.uac_addr).count();
    assert!(callers >= 1 && dialogs.len() > callers, "both sides' dialogs: {dialogs:?}");

    let probe_addr = addr(base + 9);
    let probe = sim.bind_udp(BindUdpOpts::new(probe_addr, 16)).await.expect("the probe binds");
    for (call_id, party) in &dialogs {
        probe.send_to(&options(call_id, probe_addr), *party).await.expect("the OPTIONS goes");
        let answer = tokio::time::timeout(Duration::from_secs(2), probe.recv())
            .await
            .unwrap_or_else(|_| panic!("no answer to the OPTIONS on {call_id} at {party}"))
            .expect("the fabric is up");
        let status = String::from_utf8_lossy(&answer.raw[..answer.raw.len().min(15)]).to_string();
        assert_eq!(status, "SIP/2.0 200 OK\r", "on {call_id} at {party}");
    }
}
