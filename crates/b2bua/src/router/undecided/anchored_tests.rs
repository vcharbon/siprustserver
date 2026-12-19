//! A re-ask on an anchored call, whose record an earlier owner's creation
//! write left owing a relay session that owner's consult may have allocated:
//! the record the call ends from owes the release of the session by the one
//! name every owner allocates it under, whether the re-ask's route trips a
//! per-call cap or its decision ends the call unrouted. A record born with
//! no slot owes the session from the re-ask's own allocation. The re-ask's
//! opening names the relay interfaces its own route states.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua_core::anchor::grant_session;
use call::{Call, CallModelState};

use crate::anchor::{
    session_name, session_owed, AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer,
    CallAnchor, MediaInterfaces, Open, Probe, Unreachable,
};
use crate::config::{AgeCap, B2buaConfig, Cap};
use crate::decision::test_adapter::{reject, route_to};
use crate::decision::{NewCallResponse, ScriptedDecisionEngine};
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

/// A re-ask whose route states the relay interface of each side asks the
/// opening its route states, each interface on its own side, as the
/// consult of the turn the call was born in asks it.
#[tokio::test(start_paused = true)]
async fn a_reask_opens_each_side_on_the_interface_its_route_states() {
    let decision = ScriptedDecisionEngine::builder()
        .fallback(|_| {
            let mut route = route_to("127.0.0.2", 9);
            let interfaces =
                MediaInterfaces { caller: Some("inner".into()), callee: Some("outer".into()) };
            route.features.media_interfaces = Some(interfaces);
            NewCallResponse::Route(route)
        })
        .build();
    let relay = Arc::new(Relay::default());
    let node = node(Arc::new(decision), |_| {}, &relay).await;
    let ctx = node.core.router_ctx().clone();
    let call = born();
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);

    super::reask_turn(&ctx, &call_ref, budget()).await;
    let opened = relay.opened();
    let sides: Vec<(Option<&str>, Option<&str>)> = opened
        .iter()
        .map(|open| (open.caller.interface.as_deref(), open.callee.interface.as_deref()))
        .collect();
    assert_eq!(sides, [(Some("inner"), Some("outer"))]);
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

/// A relay whose sends of a name beginning [`STALLED`] are never answered,
/// and which answers every other command, keeping the name of each
/// release.
#[derive(Default)]
struct Stalling {
    opened: Mutex<Vec<String>>,
    released: Mutex<Vec<String>>,
}

/// The prefix of the names a [`Stalling`] relay never answers.
const STALLED: &str = "stalled-";

#[async_trait]
impl AnchorPort for Stalling {
    fn pair(&self) -> &str {
        PAIR
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.opened.lock().unwrap().push(open.session.clone());
        Err(AnchorRefused("not in this test".to_string()))
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        if command.session().starts_with(STALLED) {
            std::future::pending::<()>().await;
        }
        if let AnchorCommand::Release(release) = command {
            self.released.lock().unwrap().push(release.session.clone());
        }
        Ok(Answer::Taken)
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(BTreeSet::new())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        Ok(Probe::default())
    }
}

/// The earlier owner may have allocated before it stopped: a re-ask whose
/// opening the worker's command queue refuses before the relay is asked
/// still releases the session by its name.
#[tokio::test(start_paused = true)]
async fn a_reask_refused_behind_the_relay_s_command_queue_still_releases_the_session() {
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let relay = Arc::new(Stalling::default());
    let node = node_on(decision, |_| {}, relay.clone()).await;
    let ctx = node.core.router_ctx().clone();
    let worker_relay = ctx.anchor.as_ref().expect("the worker is given the relay");
    let bounds = crate::anchor::RelayBounds::default();
    for n in 0..=bounds.in_flight {
        let release = crate::anchor::Release::new(format!("{STALLED}{n}"));
        worker_relay.hand_over(AnchorCommand::Release(release));
    }
    tokio::time::sleep(bounds.admit_wait + Duration::from_millis(1)).await;
    assert_eq!(worker_relay.backlog().waiting, 1, "one waits behind a full pool");
    let call = born();
    let (call_ref, name) = (call.call_ref.clone(), session_name(&call).to_string());
    ctx.state.create(call, None);

    super::reask_turn(&ctx, &call_ref, budget()).await;
    assert_eq!(worker_relay.counts().refused_behind, 1, "refused before the relay is asked");
    tokio::time::sleep(bounds.send * 2).await;
    assert!(relay.opened.lock().unwrap().is_empty(), "the relay is asked for no session");
    assert_eq!(*relay.released.lock().unwrap(), vec![name], "released once, by its name");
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
