//! A re-ask on an anchored call, whose record an earlier owner's creation
//! write left owing a relay session that owner's consult may have allocated:
//! the record the call ends from owes the release of the session by the one
//! name every owner allocates it under, whether the re-ask's route trips a
//! per-call cap or its decision ends the call unrouted. A record born with
//! no slot owes the session from the re-ask's own allocation.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua_core::anchor::grant_session;
use call::{Call, CallModelState};

use crate::anchor::{
    session_name, session_owed, AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer,
    CallAnchor, Open, Probe, Unreachable,
};
use crate::config::{AgeCap, B2buaConfig, Cap};
use crate::decision::test_adapter::reject;
use crate::decision::ScriptedDecisionEngine;
use crate::effects::{FireAndForgetEffect, HandlerEffects};
use crate::router::test_relay::{born, born_with_no_relay, node, node_on, Relay, PAIR};
use crate::setup_budget::SetupBudget;

/// The sessions `call`'s end releases.
fn released_at_the_end(ctx: &crate::router::RouterCtx, call: &Call) -> Vec<String> {
    let mut effects = HandlerEffects::new();
    ctx.obligations.settle(call, &mut effects);
    effects
        .fire_and_forget
        .into_iter()
        .filter_map(|effect| match effect {
            FireAndForgetEffect::Anchor(AnchorCommand::Release(release)) => Some(release.session),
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
    let earlier = relay.open(&Open::new(session_name(&call), PAIR)).await.unwrap();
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

/// A relay that takes a session's side A and never answers its allocation:
/// the setup stops between the session's two sides.
#[derive(Default)]
struct SideAOnly {
    asked: Mutex<Vec<String>>,
    held: Mutex<BTreeSet<String>>,
}

impl SideAOnly {
    /// The name of every allocation asked, in order.
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// The sessions the relay holds a side of.
    fn held(&self) -> Vec<String> {
        self.held.lock().unwrap().iter().cloned().collect()
    }
}

#[async_trait]
impl AnchorPort for SideAOnly {
    fn pair(&self) -> &str {
        PAIR
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.asked.lock().unwrap().push(open.session.clone());
        self.held.lock().unwrap().insert(open.session.clone());
        std::future::pending().await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        if let AnchorCommand::Release(release) = command {
            self.held.lock().unwrap().remove(&release.session);
        }
        Ok(Answer::Taken)
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(self.held.lock().unwrap().clone())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        let held = self.held.lock().unwrap().clone();
        Ok(Probe { held, ..Probe::default() })
    }
}

/// The call was born on a worker given no relay, so its record carries no
/// slot; the re-ask's consult allocates, and the opening's bound runs out
/// with side A held: the call ends refused, and its end releases what the
/// relay holds.
#[tokio::test(start_paused = true)]
async fn a_reask_of_a_call_born_with_no_relay_releases_the_side_its_unanswered_opening_left_held() {
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let relay = Arc::new(SideAOnly::default());
    let node = node_on(decision, |_| {}, relay.clone()).await;
    let ctx = node.core.router_ctx().clone();
    let call = born_with_no_relay();
    assert!(!session_owed(&call), "the record carries no anchor slot");
    let (call_ref, name) = (call.call_ref.clone(), session_name(&call).to_string());
    ctx.state.create(call, None);

    super::reask_turn(&ctx, &call_ref, budget()).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(relay.asked(), vec![name], "the re-ask's consult allocated");
    let ended = ctx.state.peek(&call_ref).is_none_or(|c| c.state == CallModelState::Terminated);
    assert!(ended, "the refused call is over");
    assert_eq!(relay.held(), Vec::<String>::new(), "the side the relay took is released");
}
