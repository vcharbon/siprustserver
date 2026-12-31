//! What the thaw fence holds costs no call but its own: one call's flood takes
//! neither the room nor the turns of the others, and what the backup's answer
//! frees, or draws, is taken in a bounded number per turn of the router loop.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::test_support::{answered, invite, node_probed, Node};
use super::ReplCommand;
use crate::config::B2buaConfig;
use crate::decision::ScriptedDecisionEngine;
use crate::initial_invite::build_initial_call;
use crate::repl::ThawBounds;
use crate::store::CallTopology;
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnPoint, TurnProbe, TurnProbes};

/// The most events one turn of the loop takes in, whatever is free or due.
const PER_TURN: usize = 200;

/// The calls of the events each turn of the loop took in, and the calls whose
/// turns landed.
#[derive(Default)]
struct Loop {
    turns: Mutex<Vec<Vec<String>>>,
    landed: Mutex<Vec<String>>,
}

impl TurnProbe for Loop {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        if mark.point == TurnPoint::Logged {
            self.landed.lock().unwrap().push(mark.call_ref.to_string());
        }
        None
    }

    fn router_turn(&self, _node: &str) -> Option<Hold> {
        self.turns.lock().unwrap().push(Vec::new());
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        if let SharedStep::Event(CallEvent::InternalEvent { call_ref, .. }) = step {
            if let Some(turn) = self.turns.lock().unwrap().last_mut() {
                turn.push(call_ref.clone());
            }
        }
    }
}

/// `w0`, whose backup `w1` answered a catch-up once, then `w0` stood still past
/// the freeze bound.
struct Scene {
    n: Node,
    seen: Arc<Loop>,
}

impl Scene {
    async fn new(tune: impl FnOnce(&mut B2buaConfig)) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
        let seen = Arc::new(Loop::default());
        let probes = TurnProbes::new(seen.clone());
        let n = node_probed(&net, "w0", decision, tune, Vec::new(), probes).await;
        Self { n, seen }
    }

    /// A call `cid` answered here, backed by `backup`.
    fn call(&self, backup: &str, cid: &str) -> String {
        let call = answered("w0", backup, cid);
        let topology = CallTopology::new("w0", backup, 1, 0);
        self.n.core.router_ctx().state.create(call.clone(), Some(topology));
        call.call_ref
    }

    /// A call `cid` whose INVITE is unanswered, backed by `w1`.
    fn ringing(&self, cid: &str) {
        let src: SocketAddr = "10.0.0.9:5060".parse().unwrap();
        let config = B2buaConfig::default();
        let mut ids = sip_ids::TurnIds::fixed(1);
        let call = build_initial_call(&invite("w0", "w1", cid), src, &config, &mut ids, 0);
        let topology = CallTopology::new("w0", "w1", 1, 0);
        self.n.core.router_ctx().state.create(call, Some(topology));
    }

    /// The gap starts the catch-up of `w1`.
    fn thaws(&self) {
        let fence = self.n.core.router_ctx().thaw.as_ref().expect("a replicating node");
        let opened = fence.stream_opening("w1");
        fence.caught_up("w1", opened);
        fence.router_woke(ThawBounds::default().freeze_gap + Duration::from_millis(1));
        assert!(fence.catching_up(), "the gap holds the calls of w1");
    }

    /// `times` events of `call_ref` reach the loop.
    fn raise(&self, call_ref: &str, times: usize) {
        for _ in 0..times {
            let event = CallEvent::InternalEvent {
                call_ref: call_ref.to_string(),
                topic: "raised".into(),
                outcome: String::new(),
                payload: serde_json::Value::Null,
                body: Vec::new(),
                incarnation: None,
            };
            self.n.core.router_ctx().reentry_tx.send(event).unwrap();
        }
    }

    /// `w1` answers the catch-up.
    fn answered_by_the_backup(&self) {
        let fence = self.n.core.router_ctx().thaw.as_ref().expect("a replicating node");
        let answer = ReplCommand::CaughtUp { peer: "w1".into(), asked: fence.asked("w1") };
        self.n.core.fail_back_sender().expect("a wired node").send(answer).unwrap();
    }

    /// The calls whose turns landed, once the loop took in what reached it.
    async fn landed(&self) -> Vec<String> {
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.seen.landed.lock().unwrap().clone()
    }

    /// The most events one turn of the loop took in.
    fn most_in_a_turn(&self) -> usize {
        self.seen.turns.lock().unwrap().iter().map(Vec::len).max().unwrap_or_default()
    }
}

/// The calls of the backup that catches up take none of the turns a call of
/// another backup needs, one of them flooded.
#[tokio::test(start_paused = true)]
async fn a_flood_of_a_held_call_leaves_the_turns_of_the_others() {
    const AT_ONCE: usize = 8;
    let s = Scene::new(|c| c.event_dispatch_concurrency = AT_ONCE).await;
    let flooded = s.call("w1", "flooded");
    let held: Vec<_> = (0..AT_ONCE).map(|n| s.call("w1", &format!("held-{n}"))).collect();
    let free = s.call("w2", "free");
    s.thaws();
    s.raise(&flooded, 1_500);
    held.iter().for_each(|call_ref| s.raise(call_ref, 1));
    s.raise(&free, 1);
    assert_eq!(s.landed().await, [free], "served while the backup of the others catches up");
}

/// The backup's answer frees the events of forty calls.
#[tokio::test(start_paused = true)]
async fn what_the_answer_frees_is_taken_in_a_bounded_number_per_turn() {
    const EACH: usize = 16;
    let s = Scene::new(|_| {}).await;
    let calls: Vec<_> = (0..40).map(|n| s.call("w1", &format!("held-{n}"))).collect();
    s.thaws();
    calls.iter().for_each(|call_ref| s.raise(call_ref, EACH));
    assert!(s.landed().await.is_empty(), "the fence holds them");
    s.answered_by_the_backup();
    let landed = s.landed().await;
    for call_ref in &calls {
        assert_eq!(landed.iter().filter(|c| *c == call_ref).count(), EACH, "each is served");
    }
    let most = s.most_in_a_turn();
    assert!(most <= PER_TURN, "{most} events in one turn");
}

/// The backup's answer draws a turn of each call with an INVITE to serve, and
/// frees the event of another call, which waits for few of them.
#[tokio::test(start_paused = true)]
async fn what_the_answer_draws_is_taken_in_a_bounded_number_per_turn() {
    let s = Scene::new(|_| {}).await;
    (0..600).for_each(|n| s.ringing(&format!("ringing-{n}")));
    let held = s.call("w1", "held");
    s.thaws();
    s.raise(&held, 1);
    assert!(s.landed().await.is_empty(), "the fence holds it");
    s.answered_by_the_backup();
    let landed = s.landed().await;
    assert!(landed.contains(&held));
    let most = s.most_in_a_turn();
    assert!(most <= PER_TURN, "{most} events in one turn");
    let taken = s.seen.turns.lock().unwrap().concat();
    assert_eq!(taken.len(), 601, "each call has its turn");
    let ahead = taken.iter().position(|call_ref| *call_ref == held);
    assert!(ahead.is_some_and(|ahead| ahead <= PER_TURN), "behind {ahead:?} of them");
}
