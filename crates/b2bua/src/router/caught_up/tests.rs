//! A backup's answer reads every call it backs: the loop takes them a bounded
//! number per turn, and what the catch-up held waits for the last of them.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use sip_net_testkit::SimulatedSignalingNetwork;

use crate::decision::ScriptedDecisionEngine;
use crate::repl::{ThawBounds, ThawFence};
use crate::router::test_support::{answered, node_probed};
use crate::router::ReplCommand;
use crate::store::CallTopology;
use crate::turn_probe::{Hold, TurnMark, TurnProbe, TurnProbes};

/// The calls `w1` backs.
const CALLS: usize = 1_000;
/// The most of them one turn of the loop reads.
const PER_TURN: usize = 200;

/// At each turn of the loop, how many of `calls` are rechecked, and whether
/// the catch-up still holds them.
#[derive(Default)]
struct Marks {
    calls: OnceLock<(ThawFence, Vec<String>)>,
    turns: Mutex<Vec<(usize, bool)>>,
}

impl Marks {
    fn look(&self) {
        let Some((fence, calls)) = self.calls.get() else { return };
        let marked = calls.iter().filter(|call_ref| fence.rechecks(call_ref)).count();
        let held = fence.holds(&calls[0]);
        self.turns.lock().unwrap().push((marked, held));
    }
}

impl TurnProbe for Marks {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn router_turn(&self, _node: &str) -> Option<Hold> {
        self.look();
        None
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_reads_the_calls_it_is_for_a_bounded_number_per_turn() {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let marks = Arc::new(Marks::default());
    let probes = TurnProbes::new(marks.clone());
    let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
    let ctx = n.core.router_ctx();
    let fence = ctx.thaw.clone().expect("a replicating node");
    let placed = |backup: &str, cid: String| {
        let call = answered("w0", backup, &cid);
        ctx.state.create(call, Some(CallTopology::new("w0", backup, 1, 0)))
    };
    let calls: Vec<_> = (0..CALLS).map(|nth| placed("w1", format!("held-{nth}"))).collect();
    let other = placed("w2", "other".into());
    let opened = fence.stream_opening("w1");
    fence.caught_up("w1", opened);
    calls.iter().for_each(|call_ref| fence.recheck_passed(call_ref));
    fence.router_woke(ThawBounds::default().freeze_gap + Duration::from_millis(1));
    marks.calls.set((fence.clone(), calls)).ok().unwrap();

    let answer = ReplCommand::CaughtUp { peer: "w1".into(), asked: fence.asked("w1") };
    n.core.fail_back_sender().expect("a wired node").send(answer).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    marks.look();

    let turns = marks.turns.lock().unwrap().clone();
    assert_eq!(turns.first(), Some(&(0, true)), "held, none read yet");
    assert_eq!(turns.last(), Some(&(CALLS, false)), "each is read, and let go");
    let most = turns.windows(2).map(|t| t[1].0.saturating_sub(t[0].0)).max();
    assert!(most <= Some(PER_TURN), "{most:?} calls read in one turn");
    let early = turns.iter().find(|(marked, held)| !held && *marked < CALLS);
    assert_eq!(early, None, "let go before each is read");
    assert!(!fence.rechecks(&other), "a call of another backup is not read");
}
