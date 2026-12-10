//! A stray drawn on a call that gives it no dialog to ride never leaves, and
//! the call's notes say so: one sent once the dialog ended, and one awaiting
//! the dialog during the call.

use std::time::Duration;

use crate::actor::*;
use crate::realcall::{CallCtx, InvitePlan};
use crate::{Agent, Harness, StrayAim, StrayMethod, ANSWER_SDP, OFFER_SDP};

fn caller(alice: &Agent, bob: &Agent, goals: Vec<Goal>, side_acts: SideActs) -> ActorSpec {
    let plan = InvitePlan {
        via: bob.addr(),
        from: None,
        to: None,
        ruri: None,
        call_id: None,
        headers: vec![],
        rewrite: Default::default(),
        presentation: Default::default(),
    };
    let invite = Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: Some(plan) });
    ActorSpec {
        role: "alice",
        agent: alice.clone(),
        disposition: Disposition::Caller,
        media: MediaState::offer(OFFER_SDP),
        goals: [vec![invite], goals].concat(),
        invite_targets: vec![("bob", bob.clone())],
        via: None,
        feed: CtxFeed::default(),
        cseq: None,
        delayed: vec![],
        answers: Default::default(),
        side_acts,
        claim: None,
    }
}

fn rejecting(bob: &Agent) -> ActorSpec {
    ActorSpec {
        role: "bob",
        agent: bob.clone(),
        disposition: Disposition::Reject(486),
        media: MediaState::answer(ANSWER_SDP),
        goals: vec![],
        invite_targets: vec![],
        via: None,
        feed: CtxFeed::default(),
        cseq: None,
        delayed: vec![],
        answers: Default::default(),
        side_acts: Default::default(),
        claim: None,
    }
}

/// Run alice's call to bob, who rejects it 486, and return its notes.
async fn rejected_call_notes(name: &str, goals: Vec<Goal>, side_acts: SideActs) -> Vec<String> {
    let h = Harness::new(name).describe("bob rejects alice's INVITE 486: no dialog opens");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let call = CallPlan {
        actors: vec![caller(&alice, &bob, goals, side_acts), rejecting(&bob)],
        plan: vec![],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let (ctx, obs) = (CallCtx::new(), ObservedState::new());
    let accepted = ("alice", Expect::one(Branch::rejected(486)));
    let run = run_call_accepting(call, accepted, obs, &ctx, Duration::from_secs(10), None).await;
    assert!(run.is_ok(), "the rejected call settles, got {run:?}");
    h.finish().await;
    ctx.notes()
}

/// A stray due once the dialog ended, on a call rejected before any dialog,
/// is noted unsent.
#[tokio::test(start_paused = true)]
async fn a_late_stray_on_a_call_rejected_before_any_dialog_is_noted_unsent() {
    let stray = Stray { method: StrayMethod::Bye, aim: StrayAim::EndedDialog };
    let late = LateStray { stray, after: Duration::from_secs(2) };
    let side_acts = SideActs { after_end: Some(late), ..SideActs::default() };
    let notes = rejected_call_notes("actor-unsent-late-stray", vec![], side_acts).await;
    let unsent = format!("{UNSENT}alice stray {}", stray.label());
    assert!(notes.contains(&unsent), "the late stray is noted unsent: {notes:?}");
}

/// A stray awaiting a confirmed dialog during the call, on a call rejected
/// before any dialog, is passed over and noted unsent.
#[tokio::test(start_paused = true)]
async fn an_in_call_stray_passed_over_on_a_rejected_call_is_noted_unsent() {
    let stray = Stray { method: StrayMethod::Bye, aim: StrayAim::UnknownDialog };
    let confirmed = Barrier::pred("confirmed", |s| s.leg("alice").phase() == LegPhase::Confirmed);
    let ended = Barrier::pred("ended", |s| s.leg("alice").phase() == LegPhase::Terminated);
    let goal = Goal::new(confirmed, GoalStep::Stray(stray)).unless(ended);
    let notes =
        rejected_call_notes("actor-unsent-in-call-stray", vec![goal], SideActs::default()).await;
    let unsent = format!("{UNSENT}alice stray {}", stray.label());
    assert!(notes.contains(&unsent), "the in-call stray is noted unsent: {notes:?}");
}
