//! An event the thaw fence holds is served to no peer, so it leaves the run of
//! panicked events as it stands (ADR-0051 §5): a loop that only panics ends
//! however many events it holds meanwhile.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::test_support::{answered, caller_bye, heard, node_probed, src, NODE_SIP_ADDR};
use crate::decision::ScriptedDecisionEngine;
use crate::repl::ThawBounds;
use crate::store::CallTopology;
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// The calls in a row, an event of each panicking, that end the loop.
const FATAL: usize = 32;

/// Panics on each event the node raised itself.
struct PanicsOnRaised;

impl TurnProbe for PanicsOnRaised {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let raised = matches!(step, SharedStep::Event(CallEvent::InternalEvent { .. }));
        assert!(!raised, "probe: panic as an event is taken in");
    }
}

/// The caller's BYE is held between the last panics but one and the last.
#[tokio::test(start_paused = true)]
async fn a_held_message_does_not_end_a_run_of_panics() {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes = TurnProbes::new(Arc::new(PanicsOnRaised));
    let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let ctx = n.core.router_ctx();
    let call = answered("w0", "w1", "held");
    ctx.state.create(call.clone(), Some(CallTopology::new("w0", "w1", 1, 0)));
    let named = AtomicUsize::new(0);
    let panic_times = |times: usize| {
        for _ in 0..times {
            let nth = named.fetch_add(1, Ordering::Relaxed);
            let _ = ctx.reentry_tx.send(CallEvent::InternalEvent {
                call_ref: format!("no-call-{nth}"),
                topic: "raised".into(),
                outcome: String::new(),
                payload: serde_json::Value::Null,
                body: Vec::new(),
                incarnation: None,
            });
        }
    };
    let fence = ctx.thaw.as_ref().expect("a replicating node");
    let opened = fence.stream_opening("w1");
    fence.caught_up("w1", opened);
    fence.router_woke(ThawBounds::default().freeze_gap + Duration::from_millis(1));
    assert!(fence.holds(&call.call_ref), "the gap holds the call");

    panic_times(FATAL - 1);
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.handler_panics_total(), FATAL as u64 - 1);
    caller.send_to(&caller_bye(&call), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    let lines = heard(caller.as_ref(), Duration::from_millis(20)).await;
    assert!(lines.is_empty(), "the BYE is held: {lines:?}");
    assert_eq!(n.core.loops().ended(), None, "the run is one short");
    panic_times(1);
    sip_clock::testkit::settle().await;
    assert!(n.core.loops().ended().is_some(), "{FATAL} in a row end the loop");
}
