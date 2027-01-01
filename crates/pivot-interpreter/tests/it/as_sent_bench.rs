//! One caller over the legs a case names, against a scripted system: what the
//! tests of a message stated as it is sent run on.

use std::collections::BTreeMap;
use std::path::PathBuf;

use pivot_interpreter::{
    Booking, ClockMode, Dir, HangUp, Lane, Outcome, RunConfig, Sut, UriComposer, VerdictStatus,
};
use pivot_schema::bundle::RecordedMessage;
use pivot_schema::PivotV3;
use scenario_harness::{Agent, Harness, SIMULATED_TRANSIT_DELAY_MS};
use serde_json::{json, Value};
use sip_net_testkit::SimulatedSignalingNetwork;

struct Composer;

impl UriComposer for Composer {
    fn compose(&self, _pos: &str, _form: Option<&str>, _is_ruri: bool) -> Option<String> {
        None
    }

    fn frozen(&self, value: &str, _kind: Option<&str>, _is_ruri: bool) -> String {
        value.to_string()
    }
}

struct Idle;

impl Sut for Idle {
    fn active_calls(&self) -> usize {
        0
    }

    fn observe(&self, name: &str) -> Result<Option<String>, String> {
        Err(format!("{name:?} is not an observable this lane publishes"))
    }
}

/// One caller, alice, on the legs a case names, against the agent `sys`.
pub struct Bench {
    pub h: Harness,
    pub alice: Agent,
    pub sys: Agent,
    pub hangup: HangUp,
    /// What the lane states of each run.
    pub config: RunConfig,
    dir: PathBuf,
}

impl Bench {
    pub async fn new(name: &str) -> Bench {
        Self::on(Harness::new(format!("pivot-as-sent-{name}")), name).await
    }

    /// [`new`](Self::new), its SIP over UDP whatever the environment asks, for
    /// `reason`.
    pub async fn over_datagrams(name: &str, reason: &'static str) -> Bench {
        let scenario = format!("pivot-as-sent-{name}");
        let h = Harness::over_datagrams(scenario, SIMULATED_TRANSIT_DELAY_MS, reason);
        Self::on(h, name).await
    }

    /// [`new`](Self::new), its SIP over connections whatever the environment asks.
    pub async fn over_connections(name: &str) -> Bench {
        let net = SimulatedSignalingNetwork::new(SIMULATED_TRANSIT_DELAY_MS);
        Self::on(Harness::over_connections(format!("pivot-as-sent-{name}"), net), name).await
    }

    async fn on(h: Harness, name: &str) -> Bench {
        let alice = h.agent("alice", "127.0.0.1:5166").await;
        let sys = h.agent("sys", "127.0.0.1:5193").await;
        let dir = std::env::temp_dir().join(format!("pivot-as-sent-{name}-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("resources")).expect("the case directory");
        let config = RunConfig::new("upstream-demo", ClockMode::Virtual, sys.addr().to_string());
        Bench { h, alice, sys, hangup: HangUp::default(), config, dir }
    }

    /// Store `bytes` as the resource `name` of the case.
    pub fn resource(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.dir.join("resources").join(name), bytes).expect("a resource");
    }

    /// Run `flow` over alice's `legs`, `extra` the document's further fields, against a
    /// system that reports no active call.
    pub async fn run(&self, legs: &[&str], flow: Vec<Value>, extra: Value) -> Outcome {
        self.run_against(&Idle, legs, flow, extra).await
    }

    /// [`run`](Self::run) against the system `sut` states.
    pub async fn run_against(
        &self,
        sut: &dyn Sut,
        legs: &[&str],
        flow: Vec<Value>,
        extra: Value,
    ) -> Outcome {
        let legs: Vec<Value> =
            legs.iter().map(|leg| json!({ "actor": "uac1", "dir": "out", "id": leg })).collect();
        let mut document = json!({
            "pivot_version": 3,
            "actors": [{ "endpoint": "ep-caller", "id": "uac1", "kind": "uac" }],
            "calls": [],
            "case": { "family": "transparent", "id": "as-sent", "lanes": { "upstream-demo": "ok" },
                      "origin": "authored", "title": "as sent", "variant": "repro" },
            "endpoints": [{ "binding": "dedicated", "id": "ep-caller",
                            "observed": "127.0.0.1:5060", "side": "peer" }],
            "identities": [],
            "legs": legs,
            "timing": { "expect_budget_ms": 10000, "settle_budget_ms": 60000 },
            "flow": flow,
        });
        let fields = document.as_object_mut().expect("an object");
        fields.extend(extra.as_object().expect("an object").clone());
        let postconditions = fields.entry("postconditions").or_insert_with(|| json!({}));
        postconditions["cdr"] = json!({ "absent": "the system side is a scripted agent" });
        let document = PivotV3::from_json(&document.to_string()).expect("the document parses");
        let report = pivot_schema::lint::lint(&document);
        assert!(!report.has_errors(), "{}", report.render());
        let lane = Lane {
            agents: BTreeMap::from([("uac1".to_string(), self.alice.clone())]),
            route_target: self.sys.addr(),
            leg_route_targets: Default::default(),
            media: Booking::new("127.0.0.1", 40000),
            base_dir: self.dir.clone(),
            composer: &Composer,
            events: None,
            injector: None,
            tap: None,
            window: pivot_interpreter::Window::NONE,
            hangup: self.hangup.clone(),
            reader: std::sync::Arc::new(sip_message::CustomParser::built()),
        };
        pivot_interpreter::replay(
            document,
            self.config.clone(),
            lane,
            sut,
            &self.dir.join("bundle"),
        )
        .await
        .expect("the run replays and leaves its bundle")
    }
}

pub fn step(id: &str, leg: &str, op: &str, after: (&str, u64), msg: Value) -> Value {
    let (from, ms) = after;
    let mut step = json!({
        "id": id, "leg": leg, "op": op, "msg": msg,
        "delay": { "compressible": false, "from": from, "ms": ms, "timer_linked": false },
    });
    if op == "expect" {
        step["check"] = json!("record");
    }
    step
}

/// The message a composed request outside any dialog states.
pub fn to_callee(method: &str, sys: &Agent) -> Value {
    json!({ "method": method,
            "ruri": { "frozen": format!("sip:callee@{}", sys.addr()) },
            "from": { "frozen": "sip:caller@pivot.invalid" },
            "to": { "frozen": "sip:callee@pivot.invalid" } })
}

pub fn raw(step: &str, name: &str) -> Value {
    json!({ "id": format!("raw-{step}"), "kind": "raw-message", "step": step,
            "ref": format!("resources/{name}") })
}

/// The datagram `leg` sent from `step`.
pub fn sent(outcome: &Outcome, leg: &str, step: &str) -> RecordedMessage {
    let legs = outcome.recording.legs();
    let of_step = |m: &&RecordedMessage| m.dir == Dir::Out && m.step.as_deref() == Some(step);
    legs[leg].iter().find(of_step).unwrap_or_else(|| panic!("{step} sent nothing")).clone()
}

pub fn assert_ok(outcome: &Outcome) {
    assert_eq!(outcome.verdict.status, VerdictStatus::Ok, "{:#?}", outcome.verdict.failures);
}
