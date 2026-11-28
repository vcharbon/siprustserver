//! A re-ask on an anchored call, whose record an earlier owner's creation
//! write left owing a relay session that owner's consult may have allocated:
//! the record the call ends from owes the release of the session by the one
//! name every owner allocates it under, whether the re-ask's route trips a
//! per-call cap or its decision ends the call unrouted.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua_core::anchor::{grant_session, owe_session};
use call::Call;

use crate::anchor::{
    session_name, AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, CallAnchor,
};
use crate::config::{AgeCap, B2buaConfig, Cap};
use crate::decision::test_adapter::reject;
use crate::decision::{CallDecisionEngine, ScriptedDecisionEngine};
use crate::effects::{FireAndForgetEffect, HandlerEffects};
use crate::initial_invite::build_initial_call;
use crate::router::test_support::{invite, node_anchored, src, Node};
use crate::setup_budget::SetupBudget;

/// The relay pair of the test relay.
const PAIR: &str = "pair-a";

/// A call as the INVITE's turn creates it on a worker given a relay, before
/// the decision answers.
fn born() -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let invite = invite("w0", "w1", "anchored-reask");
    let mut call = build_initial_call(&invite, src(), &config, &mut sip_ids::TurnIds::fixed(1), 0);
    owe_session(&mut call, PAIR);
    call
}

/// The relay's address of `port`.
fn at(port: u16) -> SocketAddr {
    SocketAddr::from(([203, 0, 113, 1], port))
}

/// A relay keeping the name of every session it granted and of every
/// release it was handed.
#[derive(Default)]
struct Relay {
    granted: Mutex<Vec<String>>,
    released: Mutex<Vec<String>>,
}

impl Relay {
    /// The names of the sessions granted so far, once per allocation.
    fn granted(&self) -> Vec<String> {
        self.granted.lock().unwrap().clone()
    }

    /// The names of the sessions released so far.
    fn released(&self) -> Vec<String> {
        self.released.lock().unwrap().clone()
    }
}

#[async_trait]
impl AnchorPort for Relay {
    fn pair(&self) -> &str {
        PAIR
    }

    async fn allocate(&self, session: &str) -> Result<AnchorGrant, AnchorRefused> {
        self.granted.lock().unwrap().push(session.to_string());
        Ok(AnchorGrant { caller: at(30000), callee: at(30002) })
    }

    fn command(&self, command: AnchorCommand) {
        if let AnchorCommand::Release { session } = command {
            self.released.lock().unwrap().push(session);
        }
    }
}

/// A worker deciding by `decision`, tuned by `tune`, given `relay`.
async fn node(
    decision: Arc<dyn CallDecisionEngine>,
    tune: impl FnOnce(&mut B2buaConfig),
    relay: &Arc<Relay>,
) -> Node {
    let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
    let port: Arc<dyn AnchorPort> = relay.clone();
    node_anchored(&net, "w0", decision, tune, Vec::new(), Default::default(), Some(port)).await
}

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
