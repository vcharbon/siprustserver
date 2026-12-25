//! What a leg's response log keeps of each response: the facts always, the
//! typed message only while a goal that matches on it is pending.

use std::time::Duration;

use sip_template::MessageTemplate;

use super::testkit::*;
use crate::actor::*;
use crate::Harness;

/// How long bob rings: the 180 has met alice's goal when his 200 leaves.
const RING: Duration = Duration::from_millis(500);

/// Each response alice's log holds of a call whose 180 she expects under
/// `matcher`: its status, and whether the typed message is kept.
async fn retained(name: &str, matcher: Option<MessageTemplate>) -> Vec<(u16, bool)> {
    let h = Harness::new(name);
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let ringing = GoalStep::ExpectResponse {
        status: 180,
        cseq_method: Some("INVITE".to_string()),
        body: BodyExpect::Any,
        early: None,
        ack_body: None,
        matcher,
    };
    let initial = GoalStep::ExpectRequest {
        kind: RequestKind::Initial,
        body: BodyExpect::SdpPresent,
        matcher: None,
        rank: None,
    };
    let call = CallPlan {
        actors: vec![
            caller_spec(
                "alice",
                &alice,
                ("bob", bob.clone()),
                vec![
                    Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
                    Goal::new(Barrier::None, ringing),
                    Goal::new(Barrier::AllConfirmed(&["alice", "bob"]), GoalStep::Bye),
                ],
            ),
            scripted_spec(
                "bob",
                &bob,
                vec![
                    Goal::new(Barrier::None, initial),
                    Goal::new(Barrier::None, GoalStep::Respond { status: 180 }),
                    Goal::new(Barrier::None, GoalStep::Respond { status: 200 }).after(RING),
                ],
            ),
        ],
        plan: vec![established_phase()],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
    };
    let obs = ObservedState::new();
    let ctx = CallCtx::new();
    let verdict = run_call_with(call, obs.clone(), &ctx, Duration::from_secs(5), None).await;
    assert!(verdict.is_ok(), "the call settles, got {verdict:?}");
    h.finish().await;
    obs.with_snapshot(|s| {
        let leg = s.leg("alice");
        let invite = leg.responses().iter().filter(|f| f.cseq_method == "INVITE");
        invite.map(|f| (f.status, f.typed.is_some())).collect()
    })
}

#[tokio::test(start_paused = true)]
async fn a_response_is_kept_typed_only_while_a_matching_goal_is_pending() {
    assert_eq!(retained("actor-typed-unmatched", None).await, [(180, false), (200, false)]);
    let ringing = MessageTemplate::response(180, "Ringing", vec![], Vec::new());
    assert_eq!(retained("actor-typed-matched", Some(ringing)).await, [(180, true), (200, false)]);
}
