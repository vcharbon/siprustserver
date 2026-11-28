//! A re-ask on an anchored call, whose record an earlier owner's creation
//! write left owing a relay session that owner's consult may have allocated:
//! the record the call ends from owes the release of the session by the one
//! name every owner allocates it under, whether the re-ask's route trips a
//! per-call cap or its decision ends the call unrouted. A re-asking node
//! whose endpoint left the slice is no longer in charge of the call: it
//! neither allocates nor releases the session.

use std::sync::Arc;
use std::time::Duration;

use b2bua_core::anchor::grant_session;
use call::Call;

use crate::anchor::{session_name, AnchorCommand, AnchorPort, CallAnchor};
use crate::config::{AgeCap, B2buaConfig, Cap};
use crate::decision::test_adapter::reject;
use crate::decision::ScriptedDecisionEngine;
use crate::effects::{FireAndForgetEffect, HandlerEffects};
use crate::router::test_relay::{born, node, Relay, PAIR};
use crate::setup_budget::SetupBudget;

/// The sessions `call`'s end releases.
fn released_at_the_end(ctx: &crate::router::RouterCtx, call: &Call) -> Vec<String> {
    let mut effects = HandlerEffects::new();
    ctx.obligations.settle(call, &mut effects);
    effects
        .fire_and_forget
        .into_iter()
        .filter_map(|effect| match effect {
            FireAndForgetEffect::Anchor(AnchorCommand::Release { session }) => Some(session),
            _ => None,
        })
        .collect()
}

/// A re-ask's budget, from now.
fn budget() -> SetupBudget {
    SetupBudget::from_receipt(tokio::time::Instant::now(), Duration::from_millis(5_000))
}

#[tokio::test(start_paused = true)]
async fn a_reask_past_a_cap_on_a_record_holding_a_session_leaves_every_session_owed() {
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let tune = |c: &mut B2buaConfig| c.caps.legs = AgeCap { base: 0, per_hour: 0 };
    let relay = Arc::new(Relay::default());
    let node = node(decision, tune, &relay).await;
    let ctx = node.core.router_ctx().clone();
    let mut call = born();
    let earlier = relay.allocate(session_name(&call)).await.unwrap();
    grant_session(&mut call, PAIR, &CallAnchor::granted(earlier.caller, earlier.callee));
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);

    super::reask_turn(&ctx, &call_ref, budget()).await;
    assert_eq!(ctx.metrics.cap_trips_of(Cap::Legs), 1, "the re-ask's route tripped");
    assert_eq!(relay.granted().len(), 2, "the re-ask's consult allocated");
    let resident = ctx.state.peek(&call_ref).expect("the safepoint stays resident");
    let released = released_at_the_end(&ctx, &resident);
    for session in relay.granted() {
        assert!(released.contains(&session), "{session} is released at the end: {released:?}");
    }
}

/// The earlier owner may have allocated before it stopped: a re-ask whose
/// decision refuses the call still releases the session by its name.
#[tokio::test(start_paused = true)]
async fn a_reask_refused_by_its_decision_still_releases_the_session() {
    let decision = ScriptedDecisionEngine::builder().fallback(|_| reject(486, "Busy Here")).build();
    let relay = Arc::new(Relay::default());
    let node = node(Arc::new(decision), |_| {}, &relay).await;
    let ctx = node.core.router_ctx().clone();
    let call = born();
    let (call_ref, name) = (call.call_ref.clone(), session_name(&call).to_string());
    ctx.state.create(call, None);

    super::reask_turn(&ctx, &call_ref, budget()).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(relay.granted().is_empty(), "the refused call asks the relay for nothing");
    assert_eq!(relay.released(), vec![name], "the session is released once, by its name");
}

/// The re-asking node's endpoint left the slice: the call is its backups' to
/// route, so the route its decision returns allocates nothing, and the
/// refusal that follows releases nothing the call's new owner may hold.
#[tokio::test(start_paused = true)]
async fn a_reask_on_a_node_out_of_the_slice_neither_allocates_nor_releases_the_session() {
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let relay = Arc::new(Relay::default());
    let node = node(decision, |_| {}, &relay).await;
    let ctx = node.core.router_ctx().clone();
    node.membership.add(topology::Peer::new("w1", "w1"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    node.membership.remove("w0");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(ctx.readiness.left_the_slice(), "the node's endpoint left the slice");
    let call = born();
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);

    super::reask_turn(&ctx, &call_ref, budget()).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(relay.released(), Vec::<String>::new(), "the node releases nothing");
    assert_eq!(relay.granted(), Vec::<String>::new(), "the node allocates nothing");
}
