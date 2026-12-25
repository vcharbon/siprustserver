//! The outbox entry of the turn that ends a call, one of whose releases
//! panics: the releases behind it leave, and it leaves on the second try.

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

/// Panics on the first `step` an entry starts.
struct PanicsOnFirst {
    step: EntryStep,
    done: AtomicBool,
}

impl TurnProbe for PanicsOnFirst {
    fn reached(&self, _: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn entry_step(&self, _: &str, _: &str, step: EntryStep) {
        let first = step == self.step && !self.done.swap(true, Ordering::SeqCst);
        assert!(!first, "probe: panic on {step:?}");
    }
}

/// What an entry left of a call that ended: the limiter keys and the relay
/// sessions released, in order, and the ended call's own of each.
struct Freed {
    keys: Vec<String>,
    sessions: Vec<String>,
    key: String,
    session: String,
}

/// Another relay session the turn releases, behind the call's own.
const ANOTHER: &str = "another-session";

/// Run the entry of the turn that ends a call, releasing its limiter key, its
/// relay session and [`ANOTHER`], the first `step` of which panics.
async fn freed_past(step: EntryStep) -> Freed {
    let (limiter, relay) = (Arc::new(ReleasedKeys::default()), Arc::new(Relay::default()));
    let node = node_anchored(
        &SimulatedSignalingNetwork::new(1),
        "w0",
        Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9)),
        |_| {},
        Vec::new(),
        TurnProbes::new(Arc::new(PanicsOnFirst { step, done: AtomicBool::new(false) })),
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
    let release =
        |name: &str| FireAndForgetEffect::Anchor(AnchorCommand::Release(Release::new(name)));
    let mark = ((1, 0), true, TurnKind::on_request());
    let entry = TurnEntry {
        limiter_releases: vec![key.clone()],
        callouts: vec![release(&session), release(ANOTHER)],
        ..TurnEntry::new(&ctx, &call_ref, Arc::new(call), 0, Vec::new(), mark)
    };
    entry.run(Released::AtOnce).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(node.metrics.handler_panics_total(), 1, "the panic is counted once");
    assert_eq!(node.metrics.reaper_verdicts_total(), 0, "the call ended: no verdict");
    Freed { keys: limiter.keys(), sessions: relay.released(), key, session }
}

#[tokio::test(start_paused = true)]
async fn a_limiter_release_that_panics_costs_neither_it_nor_the_relay_releases() {
    let freed = freed_past(EntryStep::LimiterRelease).await;
    assert_eq!(freed.keys, [freed.key], "the key is released on the second try");
    assert_eq!(freed.sessions[..2], [freed.session, ANOTHER.into()], "each session is");
}

#[tokio::test(start_paused = true)]
async fn a_relay_release_that_panics_costs_neither_it_nor_the_one_behind_it() {
    let freed = freed_past(EntryStep::Callout).await;
    assert_eq!(freed.sessions, [ANOTHER.into(), freed.session], "its own on the second try");
    assert_eq!(freed.keys[0], freed.key, "the key is released");
}
