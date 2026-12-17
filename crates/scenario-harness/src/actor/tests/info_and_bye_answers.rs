//! An INFO before the answer (RFC 3261 §12.2.1), an endpoint refusing the
//! INFOs it takes, and one holding the 200 of the BYE that ends its dialog
//! (§17.1.2.2).

use std::time::Duration;

use tokio::time::Instant;

use super::testkit::{caller_spec, scripted_spec};
use crate::actor::answers::Answers;
use crate::actor::*;
use crate::{Agent, Harness, ANSWER_SDP, OFFER_SDP};

const DIGIT: &[u8] = b"Signal=5\r\nDuration=160\r\n";
const DIGIT_TYPE: &str = "application/dtmf-relay";

/// Alice running `goals` toward `bob`, an actor answering as `answers` states
/// where given.
fn plan(alice: &Agent, bob: &Agent, goals: Vec<Goal>, answers: Option<Answers>) -> CallPlan {
    let mut actors = vec![caller_spec("alice", alice, ("bob", bob.clone()), goals)];
    actors.extend(answers.map(|answers| ActorSpec {
        disposition: Disposition::Answer,
        answers,
        ..scripted_spec("bob", bob, vec![])
    }));
    CallPlan {
        actors,
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    }
}

fn invite() -> Goal {
    Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None })
}

/// The statuses of the finals `role`'s INFOs drew.
fn info_finals(s: &StateInner, role: &str) -> Vec<u16> {
    let leg = s.leg(role);
    leg.responses().iter().filter(|r| r.cseq_method == "INFO").map(|r| r.status).collect()
}

#[tokio::test(start_paused = true)]
async fn an_early_info_carries_its_body_on_the_early_dialog_and_outlives_its_refusal() {
    let h = Harness::new("actor-early-info").describe(
        "bob rings; alice sends a digit by INFO on the early dialog, which bob refuses 500 with \
         Retry-After; bob answers and alice hangs up",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let bob_task = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut invite = bob.receive("INVITE").await;
            invite.respond(180, "Ringing").await;
            let mut info = bob.receive("INFO").await;
            let seen = (info.request().body().to_vec(), info.request().to().tag().is_some());
            info.respond(500, "Server Internal Error").with_header("Retry-After", "1").await;
            invite.respond(200, "OK").with_sdp(ANSWER_SDP).await;
            bob.receive("ACK").await;
            bob.receive("BYE").await.respond(200, "OK").await;
            seen
        })
    };
    let digit = GoalStep::EarlyInfo { content_type: DIGIT_TYPE, body: DIGIT };
    let goals = vec![
        invite(),
        Goal::new(Barrier::pred("rang", |s| s.leg_rang("alice")), digit),
        Goal::new(Barrier::AllConfirmed(&["alice"]), GoalStep::Bye),
    ];
    let verdict = run_call(plan(&alice, &bob, goals, None), Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the refused INFO leaves the call up, got {verdict:?}");
    assert_eq!(bob_task.await.expect("bob's side"), (DIGIT.to_vec(), true));
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_endpoint_refusing_infos_leaves_the_call_up() {
    let h = Harness::new("actor-refuses-info").describe(
        "bob refuses alice's INFO 503; her call goes on to her BYE, sent once she took the 503",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let info = GoalStep::InDialog {
        method: sip_message::generators::InDialogMethod::Info,
        content_type: Some(DIGIT_TYPE.to_string()),
        body: Some(DIGIT.to_vec()),
        headers: vec![],
    };
    let refused = |s: &StateInner| info_finals(s, "alice") == [503];
    let goals = vec![
        invite(),
        Goal::new(Barrier::AllConfirmed(&["alice", "bob"]), info),
        Goal::new(Barrier::pred("refused", refused), GoalStep::Bye),
    ];
    let answers = Answers { info: Some(503), ..Default::default() };
    let verdict = run_call(plan(&alice, &bob, goals, Some(answers)), Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    h.finish().await;
}

/// Bob hangs up his first call, then alice calls him again: both INVITEs
/// count, as does the INFO of the second dialog.
#[tokio::test(start_paused = true)]
async fn an_invite_past_the_first_dialog_s_end_is_counted() {
    let h = Harness::new("actor-invited-twice").describe(
        "bob answers alice and hangs up; alice calls him again on a new dialog and sends an \
         INFO on it; he was invited to two calls",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let alice_task = {
        let (alice, bob) = (alice.clone(), bob.clone());
        tokio::spawn(async move {
            let mut first = alice.invite(&bob).with_sdp(OFFER_SDP).send().await;
            first.expect(200).await;
            first.ack().await;
            alice.receive("BYE").await.respond(200, "OK").await;
            let mut second = alice.invite(&bob).with_sdp(OFFER_SDP).send().await;
            second.expect(200).await;
            let mut dialog = second.ack().await;
            let info = sip_message::generators::InDialogMethod::Info;
            dialog.request(info, None).await.expect(200).await;
            dialog.bye().await.expect(200).await;
        })
    };
    let mut call = plan(&alice, &bob, vec![], Some(Answers::default()));
    call.actors.retain(|a| a.role == "bob");
    call.actors[0].goals = vec![Goal::new(Barrier::AllConfirmed(&["bob"]), GoalStep::Bye)];
    call.plan = vec![phase("invited twice, the second call over", |s| {
        let took = |method: &str| s.leg_received_count("bob", |r| r.method == method);
        s.leg_invited_count("bob") == 2 && took("INFO") == 1 && took("BYE") == 1
    })];
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "both calls were counted, got {verdict:?}");
    alice_task.await.expect("alice's side");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_held_bye_answer_ends_the_call_after_its_hold_on_the_one_bye() {
    let h = Harness::new("actor-held-bye-answer").describe(
        "bob holds his 200 to alice's BYE 700 ms, past T1: she re-sends the BYE, then takes \
         the 200; he took one BYE",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let hold = Duration::from_millis(700);
    let answers = Answers { bye_hold: hold, ..Default::default() };
    let goals = vec![invite(), Goal::new(Barrier::AllConfirmed(&["alice", "bob"]), GoalStep::Bye)];
    let mut call = plan(&alice, &bob, goals, Some(answers));
    call.plan.push(phase("one BYE, its 200 in", |s| {
        s.leg_received_count("bob", |r| r.method == "BYE") == 1
            && s.leg("alice").responses().iter().any(|r| r.cseq_method == "BYE" && r.status == 200)
    }));
    let started = Instant::now();
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the held 200 ends the call, got {verdict:?}");
    assert!(started.elapsed() >= hold, "the 200 waited out its hold");
    h.finish().await;
}
