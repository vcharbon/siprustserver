//! The calls the registry's shapes build under the command line's flags.

use std::time::Duration;

use e2e_model::{ScenarioInputs, ShapeRegistry};
use scenario_harness::actor::{ActorCall, GoalStep};
use scenario_harness::realcall::CallEnv;
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;

use super::tests::{on_network, registry};
use super::Fuzzed;
use crate::cells::CELL_ID;

/// The first `count` calls the shape `id` builds under the flags `args`.
async fn built(id: &str, args: &[&str], count: usize) -> Vec<ActorCall> {
    rung(id, args, count, None).await
}

/// As [`built`], in a run whose callees ring for `ring` where it says.
async fn rung(id: &str, args: &[&str], count: usize, ring: Option<Duration>) -> Vec<ActorCall> {
    built_of(&registry(args), id, count, ring).await
}

async fn built_of(
    shapes: &ShapeRegistry,
    id: &str,
    count: usize,
    ring: Option<Duration>,
) -> Vec<ActorCall> {
    let h = Harness::new(format!("product-calls-{id}"));
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let shape = shapes.load_scenario(id, &ScenarioInputs::default()).expect("a load body");
    let calls = (0..count).map(|n| {
        let token = format!("{id}-{n}");
        let mut env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Test", token);
        env.ring_delay = ring.unwrap_or(env.ring_delay);
        shape.build(&env).expect("the call builds")
    });
    let calls = calls.collect();
    h.finish().await;
    calls
}

/// How many of the goals of `call` are a step `wanted` takes.
fn goals(call: &ActorCall, wanted: fn(&GoalStep) -> bool) -> usize {
    call.actors.iter().flat_map(|a| &a.goals).filter(|g| wanted(&g.step)).count()
}

fn endings(call: &ActorCall) -> Vec<&'static str> {
    call.expect.branches().map(|branch| branch.name).collect()
}

#[tokio::test(start_paused = true)]
async fn the_parties_of_a_cell_probe_their_dialog_unless_told_not_to() {
    let plain = ["--fuzz-rate", "all=0", "--fuzz-cells", "then=bye,end=caller-bye,xfer=none"];
    let probe = |step: &GoalStep| {
        matches!(step, GoalStep::InDialog { method: InDialogMethod::Options, .. })
    };
    let probes = |calls: Vec<ActorCall>| -> Vec<usize> {
        calls.iter().map(|call| goals(call, probe)).collect()
    };
    assert_eq!(probes(built(CELL_ID, &plain, 5).await), [2; 5], "one probe from each party");
    let silent = [&plain[..], &["--fuzz-no-probe"]].concat();
    assert_eq!(probes(built(CELL_ID, &silent, 5).await), [0; 5]);
}

#[tokio::test(start_paused = true)]
async fn a_held_callee_rings_a_train_when_asked() {
    let trains = |calls: Vec<ActorCall>| {
        let train = |step: &GoalStep| matches!(step, GoalStep::Provisional(_));
        calls.iter().filter(|call| goals(call, train) > 0).count()
    };
    assert_eq!(trains(built("fz_basic_call", &[], 40).await), 0);
    assert!(trains(built("fz_basic_call", &["--fuzz-train"], 40).await) > 10);
}

#[tokio::test(start_paused = true)]
async fn the_drawn_names_and_values_hold_every_character_when_asked() {
    let line = |flag: &[&'static str]| {
        [&["--fuzz-rate", "all=0", "--fuzz-rate", "payload=100", "--fuzz-cells", "xfer=none"], flag]
            .concat()
    };
    let written = |calls: Vec<ActorCall>| -> Vec<String> {
        let plans = calls.iter().flat_map(|call| &call.actors).flat_map(|a| &a.goals);
        plans
            .filter_map(|goal| match &goal.step {
                GoalStep::Invite { plan: Some(plan), .. } => {
                    Some(format!("{:?} {:?}", plan.headers, plan.presentation))
                }
                _ => None,
            })
            .collect()
    };
    let usual = written(built(CELL_ID, &line(&[]), 20).await);
    assert_eq!(usual, written(built(CELL_ID, &line(&[]), 20).await), "one seed, one draw");
    assert_ne!(usual, written(built(CELL_ID, &line(&["--fuzz-all-chars"]), 20).await));
}

/// A plain answered call may be cancelled, and then accepts every race of
/// the CANCEL; any other shape keeps its own goals and endings.
#[tokio::test(start_paused = true)]
async fn only_a_plain_answered_call_is_cancelled_and_then_accepts_the_cancel_races() {
    let always = ["--fuzz-rate", "all=0", "--fuzz-rate", "cancel=100"];
    let races = ["abandoned", "answered_despite_cancel", "answered_before_cancel"];
    let cancel = |step: &GoalStep| matches!(step, GoalStep::Cancel { .. });
    for id in ["fz_basic_call", "fz_reinvite"] {
        for call in built(id, &always, 5).await {
            assert_eq!(goals(&call, cancel), 1, "{id}");
            assert_eq!(endings(&call), races, "{id}");
        }
    }
    for id in ["fz_forked", "fz_crossing_bye", "fz_invite_reject"] {
        for call in built(id, &always, 5).await {
            assert_eq!(goals(&call, cancel), 0, "{id}");
            assert_ne!(endings(&call), races, "{id}");
        }
    }
}

/// A run that rings for no time still times a cell's CANCEL against its
/// answer: the callee of a cancelled cell answers after the CANCEL reached it.
#[tokio::test(start_paused = true)]
async fn a_cancelled_cell_rings_past_its_cancel_in_a_run_that_rings_for_no_time() {
    let cancelled =
        ["--fuzz-rate", "all=0", "--fuzz-cells", "end=cancel-then-early-bye|cancel-crossing-final"];
    let calls = rung(CELL_ID, &cancelled, 40, Some(Duration::ZERO)).await;
    let delay = |call: &ActorCall, wanted: fn(&GoalStep) -> bool| {
        let mut goals = call.actors.iter().flat_map(|a| &a.goals);
        goals.find(|g| wanted(&g.step)).expect("a held answer and a CANCEL").delay
    };
    for call in &calls {
        let answer = delay(call, |step| matches!(step, GoalStep::Answer { .. }));
        let cancel = delay(call, |step| matches!(step, GoalStep::Cancel { .. }));
        assert!(
            answer > cancel,
            "the answer leaves {answer:?} past the gate, the CANCEL {cancel:?}"
        );
    }
}

/// An act timed against a network that keeps every copy is drawn on no other:
/// neither in a lossy run nor on a call that loses one message.
#[tokio::test(start_paused = true)]
async fn a_call_that_loses_copies_draws_no_act_a_loss_would_move() {
    let plain = ["--fuzz-rate", "all=0", "--fuzz-rate", "reattempt=100"];
    let losing = [&plain[..], &["--fuzz-rate", "lost-message=100"]].concat();
    for (args, lossy, drawn) in
        [(&plain[..], false, true), (&plain, true, false), (&losing, false, false)]
    {
        let shapes = on_network(&Fuzzed::default(), args, lossy).unwrap();
        let calls = built_of(&shapes, "fz_basic_call", 5, None).await;
        let again = |call: &ActorCall| call.actors.iter().any(|a| a.side_acts.reattempt.is_some());
        assert_eq!(calls.iter().any(again), drawn, "{args:?}, lossy {lossy}");
    }
}
