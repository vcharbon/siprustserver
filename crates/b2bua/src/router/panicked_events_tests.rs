//! How many calls in a row, an event of each panicking, the router loop
//! outlives (ADR-0051 §5): a call counts once, a SIP message it serves of
//! another call starts the count again, an out-of-dialog OPTIONS it answers and an
//! event of its own leave it as it stands, and a loop that only panics ends as
//! a panic of its own ends it, for the host to see.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use sip_message::{Method, SipMessage};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::test_support::{answered, heard, node_probed, src, Node, NODE_SIP_ADDR};
use crate::decision::ScriptedDecisionEngine;
use crate::loops::{LoopOut, ENDED_POLL};
use crate::store::CallTopology;
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// The calls in a row, an event of each panicking, that end the loop.
const FATAL: usize = 32;

/// The topic of the event whose intake panics.
const POISONED: &str = "poisoned";

/// Panics on each event `0` picks.
struct PanicsOn(fn(&CallEvent) -> bool);

impl TurnProbe for PanicsOn {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let picked = matches!(step, SharedStep::Event(e) if (self.0)(e));
        assert!(!picked, "probe: panic as an event is taken in");
    }
}

fn poisoned(event: &CallEvent) -> bool {
    matches!(event, CallEvent::InternalEvent { topic, .. } if topic == POISONED)
}

/// The Call-ID of the one call every message of which panics.
const ONE_CALL: &str = "one-call@unit";

/// Picks a [`poisoned`] event, and a message of [`ONE_CALL`].
fn of_one_call(event: &CallEvent) -> bool {
    let CallEvent::Sip { message, .. } = event else { return poisoned(event) };
    match message.as_ref() {
        SipMessage::Request(req) => req.call_id().as_str() == ONE_CALL,
        SipMessage::Response(_) => false,
    }
}

fn info(event: &CallEvent) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    matches!(message.as_ref(), SipMessage::Request(req) if *req.method() == Method::Info)
}

struct Scene {
    n: Node,
    proxy: Box<dyn UdpEndpoint>,
    /// The calls [`takes`](Self::takes) named so far.
    named: AtomicUsize,
}

impl Scene {
    async fn new() -> Self {
        Self::panicking_on(poisoned).await
    }

    async fn panicking_on(picks: fn(&CallEvent) -> bool) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
        let probes = TurnProbes::new(Arc::new(PanicsOn(picks)));
        let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
        let proxy = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
        Self { n, proxy, named: AtomicUsize::new(0) }
    }

    /// The router takes `count` events of `topic`, each naming a call of its
    /// own that is not here.
    async fn takes(&self, topic: &str, count: usize) {
        for _ in 0..count {
            let nth = self.named.fetch_add(1, Ordering::Relaxed);
            self.takes_for(&format!("no-call-{nth}"), topic);
        }
        sip_clock::testkit::settle().await;
    }

    /// The router is handed an event of `topic` of the call `call_ref`.
    fn takes_for(&self, call_ref: &str, topic: &str) {
        let _ = self.n.core.router_ctx().reentry_tx.send(CallEvent::InternalEvent {
            call_ref: call_ref.into(),
            topic: topic.into(),
            outcome: String::new(),
            payload: serde_json::Value::Null,
            body: Vec::new(),
            incarnation: None,
        });
    }

    /// The proxy sends its `nth` `method` request, of a dialog when `to_tag`
    /// names one.
    async fn sends(&self, method: &str, to_tag: &str, nth: usize) {
        self.sends_of(&format!("{method}-{nth}@unit"), method, to_tag, nth).await;
    }

    /// [`sends`](Self::sends), the request one of `call_id`.
    async fn sends_of(&self, call_id: &str, method: &str, to_tag: &str, nth: usize) {
        let from = src();
        let request = format!(
            "{method} sip:127.0.0.2:5080 SIP/2.0\r\n\
             Via: SIP/2.0/UDP {from};branch=z9hG4bK-{method}-{nth}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:proxy@{from}>;tag=p\r\n\
             To: <sip:127.0.0.2:5080>{to_tag}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: 1 {method}\r\n\
             Content-Length: 0\r\n\r\n"
        );
        self.proxy.send_to(request.as_bytes(), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    }

    /// The `nth` BYE of a dialog unknown here is served: answered 481.
    async fn serves_a_bye(&self, nth: usize) {
        self.sends("BYE", ";tag=unknown", nth).await;
        let lines = heard(self.proxy.as_ref(), Duration::from_millis(20)).await;
        assert!(lines.len() == 1 && lines[0].starts_with("SIP/2.0 481"), "BYE {nth}: {lines:?}");
    }

    /// The `nth` out-of-dialog OPTIONS of the proxy is answered.
    async fn answers_an_options(&self, nth: usize) {
        self.sends("OPTIONS", "", nth).await;
        let lines = heard(self.proxy.as_ref(), Duration::from_millis(20)).await;
        assert_eq!(lines.len(), 1, "OPTIONS {nth} is answered: {lines:?}");
    }

    fn runs(&self) -> bool {
        self.n.core.loops().ended().is_none()
    }
}

#[tokio::test(start_paused = true)]
async fn a_served_message_between_panics_keeps_the_loop_running() {
    let s = Scene::new().await;
    for round in 0..4 {
        s.takes(POISONED, FATAL - 1).await;
        assert!(s.runs(), "round {round}: {} panics in a row end nothing", FATAL - 1);
        s.serves_a_bye(round).await;
    }
    let caught = 4 * (FATAL as u64 - 1);
    assert_eq!(s.n.metrics.handler_panics_total(), caught, "each panic counted once");
}

/// The OPTIONS answered between the panics neither end the count nor add to
/// it, and the host hears of the loop's end within two polls.
#[tokio::test(start_paused = true)]
async fn a_loop_that_only_panics_ends_whatever_options_it_answers() {
    let s = Scene::new().await;
    for nth in 1..FATAL {
        s.takes(POISONED, 1).await;
        s.answers_an_options(nth).await;
    }
    assert!(s.runs(), "{} panics in a row end nothing", FATAL - 1);
    s.takes(POISONED, 1).await;
    let out = s.n.core.loops().wait_out(Duration::from_secs(60));
    let out = tokio::time::timeout(ENDED_POLL * 2, out).await;
    assert_eq!(out.ok(), Some(LoopOut::Ended("router")), "the panic went on");
}

/// Each panicked event ends a live call, whose verdict the loop takes in: an
/// event of its own, which starts no count again.
#[tokio::test(start_paused = true)]
async fn a_loop_whose_every_event_from_outside_panics_ends() {
    let s = Scene::new().await;
    let ctx = s.n.core.router_ctx();
    for nth in 1..=FATAL {
        assert!(s.runs(), "{} panics in a row end nothing", nth - 1);
        let call = answered("w0", "w1", &format!("live{nth}"));
        let call_ref = call.call_ref.clone();
        ctx.state.create(call, Some(CallTopology::new("w0", "w1", 1, 0)));
        s.takes_for(&call_ref, POISONED);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(s.n.metrics.reaper_verdicts_total() > 0, "verdicts were taken in between");
    assert!(!s.runs(), "{FATAL} in a row end the loop");
}

/// The proxy reads a node that answers none of its probes dead, and routes it
/// nothing else.
#[tokio::test(start_paused = true)]
async fn a_loop_that_panics_on_every_probe_of_the_proxy_ends() {
    let s = Scene::panicking_on(super::ingress::is_keepalive).await;
    for nth in 1..=FATAL {
        assert!(s.runs(), "{} panics in a row end nothing", nth - 1);
        s.sends("OPTIONS", "", nth).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!s.runs(), "{FATAL} in a row end the loop");
}

/// The INFO of each call panics and its BYE is served: a loop that serves no
/// call but those it lost a message of ends.
#[tokio::test(start_paused = true)]
async fn a_message_served_of_a_call_of_the_run_starts_no_count_again() {
    let s = Scene::panicking_on(info).await;
    for nth in 1..=FATAL {
        assert!(s.runs(), "{} panics in a row end nothing", nth - 1);
        s.sends_of(&format!("BYE-{nth}@unit"), "INFO", ";tag=unknown", nth).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        if nth < FATAL {
            s.serves_a_bye(nth).await;
        }
    }
    assert!(!s.runs(), "{FATAL} in a row end the loop");
}

/// A call whose every message panics, whether its `callRef` reads or its
/// Call-ID alone, ends no loop the others share.
#[tokio::test(start_paused = true)]
async fn one_call_whose_every_message_panics_ends_nothing() {
    let s = Scene::panicking_on(of_one_call).await;
    for nth in 0..2 * FATAL {
        s.takes_for("one-call", POISONED);
        s.sends_of(ONE_CALL, "BYE", ";tag=unknown", nth).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(s.runs(), "message {nth} of the one call ends nothing");
    }
    let caught = s.n.metrics.handler_panics_total();
    assert_eq!(caught, 4 * FATAL as u64, "each panic counted once");
    s.serves_a_bye(0).await;
}
