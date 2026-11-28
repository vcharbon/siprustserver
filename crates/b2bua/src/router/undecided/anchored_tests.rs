//! A re-ask on an anchored call whose record an earlier owner's consult left
//! holding a relay session: whatever the re-ask allocates, the record the
//! call ends from owes the release of every session the relay granted it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use call::Call;

use crate::anchor::{AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, CallAnchor};
use crate::config::{AgeCap, B2buaConfig, Cap};
use crate::decision::ScriptedDecisionEngine;
use crate::effects::{FireAndForgetEffect, HandlerEffects};
use crate::initial_invite::build_initial_call;
use crate::router::test_support::{invite, node_anchored, src};
use crate::setup_budget::SetupBudget;

/// A call as the INVITE's turn creates it, before the decision answers.
fn born() -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let invite = invite("w0", "w1", "anchored-reask");
    build_initial_call(&invite, src(), &config, &mut sip_ids::TurnIds::fixed(1), 0)
}

/// The relay's address of `port`.
fn at(port: u16) -> SocketAddr {
    SocketAddr::from(([203, 0, 113, 1], port))
}

/// A relay granting each allocation a session of its own, `relay#<n>`, and
/// keeping the name of every session it granted.
#[derive(Default)]
struct Relay {
    granted: Mutex<Vec<String>>,
}

impl Relay {
    /// The names of the sessions granted so far.
    fn granted(&self) -> Vec<String> {
        self.granted.lock().unwrap().clone()
    }

    /// Note `session` granted.
    fn grant(&self, session: String) {
        self.granted.lock().unwrap().push(session);
    }
}

#[async_trait]
impl AnchorPort for Relay {
    async fn allocate(&self, _call: &str) -> Result<AnchorGrant, AnchorRefused> {
        let session = format!("relay#{}", self.granted().len());
        self.grant(session.clone());
        Ok(AnchorGrant { session, caller: at(30000), callee: at(30002) })
    }

    fn command(&self, _command: AnchorCommand) {}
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

#[tokio::test(start_paused = true)]
async fn a_reask_past_a_cap_on_a_record_holding_a_session_leaves_every_session_owed() {
    let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let tune = |c: &mut B2buaConfig| c.caps.legs = AgeCap { base: 0, per_hour: 0 };
    let relay = Arc::new(Relay::default());
    let port: Arc<dyn AnchorPort> = relay.clone();
    let node =
        node_anchored(&net, "w0", decision, tune, Vec::new(), Default::default(), Some(port)).await;
    let ctx = node.core.router_ctx().clone();
    let mut call = born();
    let earlier = relay.allocate(&call.call_ref).await.unwrap();
    let held = CallAnchor::granted(earlier.session, earlier.caller, earlier.callee);
    b2bua_core::anchor::set_anchor(&mut call, &held);
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);

    let length = std::time::Duration::from_millis(5_000);
    let budget = SetupBudget::from_receipt(tokio::time::Instant::now(), length);
    super::reask_turn(&ctx, &call_ref, budget).await;
    assert_eq!(ctx.metrics.cap_trips_of(Cap::Legs), 1, "the re-ask's route tripped");
    assert_eq!(relay.granted().len(), 2, "the re-ask's consult allocated");
    let resident = ctx.state.peek(&call_ref).expect("the safepoint stays resident");
    let released = released_at_the_end(&ctx, &resident);
    for session in relay.granted() {
        assert!(released.contains(&session), "{session} is released at the end: {released:?}");
    }
}
