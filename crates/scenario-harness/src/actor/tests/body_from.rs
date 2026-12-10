//! An in-dialog request whose body the actor builds as its goal fires: Bob
//! answers Alice's INFO with an INFO echoing what it carried.

use std::sync::Arc;
use std::time::Duration;

use sip_message::generators::InDialogMethod;

use super::testkit::caller_spec;
use crate::actor::*;
use crate::realcall::CallCtx;
use crate::{Harness, ANSWER_SDP};

const COMMAND: &[u8] = b"command id=7";

fn info(body: Option<Vec<u8>>) -> GoalStep {
    GoalStep::InDialog { method: InDialogMethod::Info, content_type: None, body, headers: vec![] }
}

/// Bob echoes the body of the last INFO he received, prefixed `echo `.
fn echo() -> GoalStep {
    let body = BodyFrom(Arc::new(|s: &StateInner| {
        let took = s.leg_received_last("bob", |r| r.method == "INFO").map(|r| r.body.clone());
        [b"echo ".as_slice(), &took.unwrap_or_default()].concat()
    }));
    GoalStep::InDialogFrom {
        method: InDialogMethod::Info,
        content_type: None,
        body,
        headers: vec![],
    }
}

/// Alice INFOs Bob a command; Bob's INFO back carries it, built when his goal
/// fires; Alice hangs up once she took it.
#[tokio::test(start_paused = true)]
async fn an_in_dialog_body_built_as_the_goal_fires_echoes_what_the_actor_took() {
    let h = Harness::new("actor-body-from");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let established = |s: &StateInner| s.leg_at_least("alice", LegPhase::Confirmed);
    let echoed = |s: &StateInner| {
        s.leg_received_where("alice", |r| r.method == "INFO" && r.body == b"echo command id=7")
    };
    let alice_goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::pred("established", established), info(Some(COMMAND.to_vec()))),
        Goal::new(Barrier::pred("echoed", echoed), GoalStep::Bye),
    ];
    let bob_spec = ActorSpec {
        role: "bob",
        agent: bob.clone(),
        disposition: Disposition::Answer,
        media: MediaState::answer(ANSWER_SDP),
        goals: vec![Goal::new(Barrier::received("bob_took_info", "bob", "INFO"), echo())
            .after(Duration::from_millis(100))],
        invite_targets: vec![],
        via: None,
        feed: CtxFeed::default(),
        cseq: None,
        delayed: vec![],
        answers: Default::default(),
        side_acts: Default::default(),
        claim: None,
    };
    let call = CallPlan {
        actors: vec![caller_spec("alice", &alice, ("bob", bob.clone()), alice_goals), bob_spec],
        plan: vec![phase("echoed", echoed)],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let obs = ObservedState::new();
    let run = run_call_with(call, obs.clone(), &CallCtx::new(), STEP_TIMEOUT, None).await;
    assert!(run.is_ok(), "the echo reached alice and the call ended: {run:?}");
    assert!(obs.with_snapshot(echoed));
    h.finish().await;
}
