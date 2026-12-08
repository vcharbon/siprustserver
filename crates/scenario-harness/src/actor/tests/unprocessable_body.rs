//! A body the actor's UA cannot process (RFC 3261 §8.2.3): it refuses the
//! request 415, and a part it may skip is skipped.

use std::time::Duration;

use super::testkit::{caller_spec, scripted_spec};
use crate::actor::media_types::{UNSUPPORTED_ENCODING, UNSUPPORTED_TYPE};
use crate::actor::*;
use crate::Harness;

/// Alice calls bob's actor, sends an INFO with `body` once established, and
/// hangs up once it is answered `status`.
fn plan(
    alice: &crate::Agent,
    bob: &crate::Agent,
    content_type: &str,
    body: &[u8],
    headers: Vec<(String, String)>,
    status: u16,
) -> CallPlan {
    let info = GoalStep::InDialog {
        method: sip_message::generators::InDialogMethod::Info,
        content_type: Some(content_type.to_string()),
        body: Some(body.to_vec()),
        headers,
    };
    let answered = move |s: &StateInner| {
        s.leg("alice").responses().iter().any(|r| r.cseq_method == "INFO" && r.status == status)
    };
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::AllConfirmed(&["alice"]), info),
        Goal::new(Barrier::pred("answered", answered), GoalStep::Bye),
    ];
    CallPlan {
        actors: vec![
            caller_spec("alice", alice, ("bob", bob.clone()), goals),
            ActorSpec { disposition: Disposition::Answer, ..scripted_spec("bob", bob, vec![]) },
        ],
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    }
}

fn multipart(disposition: &str) -> Vec<u8> {
    format!(
        "--b1\r\nContent-Type: text/plain\r\n\r\nread me\r\n--b1\r\nContent-Type: \
         {UNSUPPORTED_TYPE}\r\nContent-Disposition: {disposition}\r\n\r\n\x01\x00\r\n--b1--\r\n"
    )
    .into_bytes()
}

#[tokio::test(start_paused = true)]
async fn an_actor_refuses_an_info_it_cannot_decode_415() {
    let h = Harness::new("actor-refuses-coding-415").describe(
        "alice's INFO body is under a content coding bob's actor does not decode: he refuses \
         it 415, and the call ends with her BYE",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let coded = vec![("Content-Encoding".to_string(), UNSUPPORTED_ENCODING.to_string())];
    let call = plan(&alice, &bob, "text/plain", b"x", coded, 415);
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_actor_refuses_a_required_part_it_cannot_process_415() {
    let h = Harness::new("actor-refuses-part-415").describe(
        "alice's INFO is a multipart whose required part bob's actor cannot process: he \
         refuses it 415, and the call ends with her BYE",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let body = multipart("render;handling=required");
    let call = plan(&alice, &bob, "multipart/mixed;boundary=b1", &body, vec![], 415);
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_actor_skips_an_optional_part_and_answers_200() {
    let h = Harness::new("actor-skips-optional-part").describe(
        "alice's INFO is a multipart whose part bob's actor cannot process is optional: he \
         answers 200, and the call ends with her BYE",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let body = multipart("render;handling=optional");
    let call = plan(&alice, &bob, "multipart/mixed;boundary=b1", &body, vec![], 200);
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    h.finish().await;
}
