//! How many panicked events in a row the router loop outlives (ADR-0051 §5):
//! an event it takes in between starts the count again, an out-of-dialog
//! OPTIONS leaves it as it stands, and a loop that only panics ends as a panic
//! of its own ends it, for the host to see.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::test_support::{heard, node_probed, src, Node, NODE_SIP_ADDR};
use crate::decision::ScriptedDecisionEngine;
use crate::loops::{LoopOut, ENDED_POLL};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// The panicked events in a row that end the loop.
const FATAL: usize = 32;

/// The topic of the event whose intake panics.
const POISONED: &str = "poisoned";

struct PanicsOnThePoisoned;

impl TurnProbe for PanicsOnThePoisoned {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let poisoned = matches!(step, SharedStep::Event(CallEvent::InternalEvent { topic, .. })
            if topic == POISONED);
        assert!(!poisoned, "probe: panic as an event is taken in");
    }
}

struct Scene {
    n: Node,
    proxy: Box<dyn UdpEndpoint>,
}

impl Scene {
    async fn new() -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
        let probes = TurnProbes::new(Arc::new(PanicsOnThePoisoned));
        let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
        let proxy = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
        Self { n, proxy }
    }

    /// The router takes `count` events of `topic`, naming no call here.
    async fn takes(&self, topic: &str, count: usize) {
        for _ in 0..count {
            let _ = self.n.core.router_ctx().reentry_tx.send(CallEvent::InternalEvent {
                call_ref: "no-call".into(),
                topic: topic.into(),
                outcome: String::new(),
                payload: serde_json::Value::Null,
                body: Vec::new(),
                incarnation: None,
            });
        }
        sip_clock::testkit::settle().await;
    }

    /// The `nth` out-of-dialog OPTIONS of the proxy is answered.
    async fn answers_an_options(&self, nth: usize) {
        let options = format!(
            "OPTIONS sip:127.0.0.2:5080 SIP/2.0\r\n\
             Via: SIP/2.0/UDP {from};branch=z9hG4bK-keepalive-{nth}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:proxy@{from}>;tag=p\r\n\
             To: <sip:127.0.0.2:5080>\r\n\
             Call-ID: keepalive-{nth}@unit\r\n\
             CSeq: 1 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n",
            from = src()
        );
        self.proxy.send_to(options.as_bytes(), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
        let lines = heard(self.proxy.as_ref(), Duration::from_millis(20)).await;
        assert_eq!(lines.len(), 1, "OPTIONS {nth} is answered: {lines:?}");
    }

    fn runs(&self) -> bool {
        self.n.core.loops().ended().is_none()
    }
}

#[tokio::test(start_paused = true)]
async fn a_served_event_between_panics_keeps_the_loop_running() {
    let s = Scene::new().await;
    for round in 0..4 {
        s.takes(POISONED, FATAL - 1).await;
        assert!(s.runs(), "round {round}: {} panics in a row end nothing", FATAL - 1);
        s.takes("served", 1).await;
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
