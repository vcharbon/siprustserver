//! The outbox entry of the turn that ends a call whose limiter release panics:
//! the relay release behind it leaves, and the limiter key is released on the
//! second try.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use call::CallModelState;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::super::TurnKind;
use super::TurnEntry;
use crate::anchor::{session_name, AnchorCommand, Release};
use crate::decision::ScriptedDecisionEngine;
use crate::effects::FireAndForgetEffect;
use crate::router::test_relay::{born, Relay};
use crate::router::test_support::{node_anchored, ReleasedKeys};
use crate::turn_probe::{EntryStep, Hold, Released, TurnMark, TurnProbe, TurnProbes};

/// Panics on the first limiter release an entry queues.
#[derive(Default)]
struct FirstReleasePanics(AtomicBool);

impl TurnProbe for FirstReleasePanics {
    fn reached(&self, _: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn entry_step(&self, _: &str, _: &str, step: EntryStep) {
        let first = step == EntryStep::LimiterRelease && !self.0.swap(true, Ordering::SeqCst);
        assert!(!first, "probe: panic on a limiter release");
    }
}

#[tokio::test(start_paused = true)]
async fn a_limiter_release_that_panics_costs_neither_it_nor_the_relay_release() {
    let (limiter, relay) = (Arc::new(ReleasedKeys::default()), Arc::new(Relay::default()));
    let node = node_anchored(
        &SimulatedSignalingNetwork::new(1),
        "w0",
        Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9)),
        |_| {},
        Vec::new(),
        TurnProbes::new(Arc::new(FirstReleasePanics::default())),
        limiter.clone(),
        Some(relay.clone()),
    )
    .await;
    let ctx = node.core.router_ctx().clone();
    let mut call = born();
    call.state = CallModelState::Terminated;
    let (call_ref, key) = (call.call_ref.clone(), call.limiter.key().to_string());
    let session = session_name(&call).to_string();
    ctx.state.create(call.clone(), None);
    let release = AnchorCommand::Release(Release::new(&session));
    let mark = ((1, 0), true, TurnKind::on_request());
    let entry = TurnEntry {
        limiter_releases: vec![key.clone()],
        callouts: vec![FireAndForgetEffect::Anchor(release)],
        ..TurnEntry::new(&ctx, &call_ref, Arc::new(call), 0, Vec::new(), mark)
    };
    entry.run(Released::AtOnce).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(limiter.keys(), [key], "the key is released on the second try");
    assert_eq!(relay.released().first(), Some(&session), "the relay session is released");
    assert_eq!(node.metrics.handler_panics_total(), 1, "the panic is counted once");
    assert_eq!(node.metrics.reaper_verdicts_total(), 0, "the call ended: no verdict");
}
