//! Messages of several calls held on one worker's confirmation, refuted: one
//! whose handling panics costs no other its own.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use sip_message::SipMessage;
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::time::Instant;

use super::{let_go_refuted, Refuted, Routed};
use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{invite, node_probed, src};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// Panics on the first message let go.
#[derive(Default)]
struct PanicsOnTheFirst(AtomicBool);

impl TurnProbe for PanicsOnTheFirst {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let first = matches!(step, SharedStep::Refuted(_)) && !self.0.swap(true, Ordering::SeqCst);
        assert!(!first, "probe: letting the message go panics");
    }
}

#[tokio::test(start_paused = true)]
async fn a_held_message_whose_handling_panics_costs_no_other_call_its_own() {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes = TurnProbes::new(Arc::new(PanicsOnTheFirst::default()));
    let n = node_probed(&net, "w1", decision, |_| {}, Vec::new(), probes).await;
    let ctx = n.core.router_ctx().clone();
    let foreign = Refuted::DroppedAsForeign { received: Instant::now() };
    let held: Vec<Routed> = [("one", Refuted::Left), ("two", Refuted::Left), ("three", foreign)]
        .into_iter()
        .map(|(cid, refuted)| {
            let event = CallEvent::sip(SipMessage::Request(invite("w0", "w1", cid)), src());
            Routed { event, refuted }
        })
        .collect();

    let letting_go = tokio::spawn({
        let ctx = ctx.clone();
        async move { let_go_refuted(&ctx, "w0", &held).await }
    });
    let _ = letting_go.await;
    assert_eq!(n.metrics.routed_dropped_total(), 1, "the second is let go");
    assert_eq!(n.metrics.foreign_invite_copies_dropped_total(), 1, "and so is the third");
    assert_eq!(n.metrics.contained_panics_total(), 1, "the panic is counted");
}
