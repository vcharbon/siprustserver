//! A party meets the refusals RFC 3261 gives an in-dialog request: a 500
//! stating Retry-After to her re-INVITE is retried after that delay (§14.1),
//! and a 481 to her request ends her dialog (§12.2.1.2).

use std::time::Duration;

use super::testkit::{caller_spec, scripted_spec};
use crate::actor::*;
use crate::{Harness, ANSWER_SDP};

/// Alice calls bob, then sends `step` once established, then hangs up once
/// `done` holds.
fn plan(
    alice: &crate::Agent,
    bob: &crate::Agent,
    step: GoalStep,
    done: fn(&StateInner) -> bool,
) -> CallPlan {
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::AllConfirmed(&["alice"]), step),
        Goal::new(Barrier::pred("done", done), GoalStep::Bye),
    ];
    CallPlan {
        actors: vec![caller_spec("alice", alice, ("bob", bob.clone()), goals)],
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    }
}

#[tokio::test(start_paused = true)]
async fn a_reinvite_refused_500_with_retry_after_is_retried_after_it() {
    let h = Harness::new("actor-reinvite-500-retry-after").describe(
        "bob refuses alice's re-INVITE 500 with Retry-After: 2; she sends it again 2 s \
         later, bob answers, and the call ends",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let bob_task = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut invite = bob.receive("INVITE").await;
            invite.respond(200, "OK").with_sdp(ANSWER_SDP).await;
            bob.receive("ACK").await;
            let mut first = bob.receive("INVITE").await;
            first.respond(500, "Server Internal Error").with_header("Retry-After", "2").await;
            let refused_at = tokio::time::Instant::now();
            let mut again = bob.receive("INVITE").await;
            assert!(refused_at.elapsed() >= Duration::from_secs(2), "after the Retry-After");
            again.respond(200, "OK").with_sdp(ANSWER_SDP).await;
            bob.receive("ACK").await;
            bob.receive("BYE").await.respond(200, "OK").await;
        })
    };
    let renegotiated = |s: &StateInner| s.leg("alice").reneg_count() >= 1;
    let call = plan(&alice, &bob, GoalStep::Reinvite, renegotiated);
    let verdict = run_call(call, Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    bob_task.await.expect("bob's side completes");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_request_refused_481_ends_the_dialog() {
    let h = Harness::new("actor-info-481").describe(
        "bob no longer knows the dialog and answers alice's INFO 481: her dialog ends, her \
         remaining goals with it",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let bob_task = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut invite = bob.receive("INVITE").await;
            invite.respond(200, "OK").with_sdp(ANSWER_SDP).await;
            bob.receive("ACK").await;
            bob.receive("INFO").await.respond(481, "Call/Transaction Does Not Exist").await;
        })
    };
    let info = GoalStep::InDialog {
        method: sip_message::generators::InDialogMethod::Info,
        content_type: None,
        body: None,
        headers: vec![],
    };
    let informed = |s: &StateInner| {
        s.leg("alice").responses().iter().any(|r| r.cseq_method == "INFO" && r.status == 200)
    };
    let verdict = run_call(plan(&alice, &bob, info, informed), Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "her dialog ended and the call tore down, got {verdict:?}");
    bob_task.await.expect("bob's side completes");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_update_refused_with_no_retry_finishes_its_renegotiation() {
    let h = Harness::new("actor-update-488").describe(
        "bob refuses alice's UPDATE 488, which asks no retry: her renegotiation finishes with \
         the session unchanged (RFC 3261 §14.1), and her BYE gated on it follows at once",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let bob_task = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut invite = bob.receive("INVITE").await;
            invite.respond(200, "OK").with_sdp(ANSWER_SDP).await;
            bob.receive("ACK").await;
            bob.receive("UPDATE").await.respond(488, "Not Acceptable Here").await;
            bob.receive("BYE").await.respond(200, "OK").await;
        })
    };
    let renegotiated = |s: &StateInner| s.leg("alice").reneg_count() >= 1;
    let started = tokio::time::Instant::now();
    let verdict =
        run_call(plan(&alice, &bob, GoalStep::Update, renegotiated), Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "no wait for a reneg that never comes");
    bob_task.await.expect("bob's side completes");
    h.finish().await;
}

/// Bob's actor takes no transfer: his 2xx to alice's INVITE and OPTIONS and
/// his 405 to her REFER each state in `Allow` the methods he serves, REFER
/// not among them (RFC 3261 §20.5, §21.4.6).
#[tokio::test(start_paused = true)]
async fn an_actor_that_takes_no_transfer_states_one_allow() {
    let h = Harness::new("actor-one-allow");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let options = GoalStep::InDialog {
        method: sip_message::generators::InDialogMethod::Options,
        content_type: None,
        body: None,
        headers: vec![],
    };
    let refer = GoalStep::Refer {
        refer_to: "<sip:charlie@127.0.0.1:5080>".into(),
        authorization: None,
        referred_by: None,
    };
    let answered = |s: &StateInner| {
        s.leg("alice").responses().iter().any(|r| r.cseq_method == "OPTIONS" && r.status == 200)
    };
    let refused = |s: &StateInner| {
        s.leg("alice").responses().iter().any(|r| r.cseq_method == "REFER" && r.status == 405)
    };
    let mut call = plan(&alice, &bob, options, refused);
    call.actors[0].goals.insert(2, Goal::new(Barrier::pred("answered", answered), refer));
    call.actors
        .push(ActorSpec { disposition: Disposition::Answer, ..scripted_spec("bob", &bob, vec![]) });
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");

    let entries = h.wire_entries();
    let allow = |start: &str, method: &str| {
        let raws = entries.iter().map(|e| String::from_utf8_lossy(&e.raw).to_string());
        let answer = raws
            .filter(|raw| raw.starts_with(start))
            .find(|raw| raw.lines().any(|l| l.starts_with("CSeq:") && l.ends_with(method)))
            .unwrap_or_else(|| panic!("bob's {start} to the {method}"));
        answer.lines().find(|l| l.starts_with("Allow:")).unwrap_or("no Allow").to_string()
    };
    let served = "Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, INFO, NOTIFY, PRACK, MESSAGE";
    assert_eq!(allow("SIP/2.0 405", "REFER"), served);
    assert_eq!(allow("SIP/2.0 200", "INVITE"), served);
    assert_eq!(allow("SIP/2.0 200", "OPTIONS"), served);
    h.finish().await;
}

/// Bob's actor takes no transfer: he refuses alice's REFER 405 with an
/// `Allow` that does not name REFER (RFC 3261 §21.4.6), and forms no
/// subscription (RFC 3515 §2.4.4). The call goes on to her BYE.
#[tokio::test(start_paused = true)]
async fn an_actor_that_takes_no_transfer_refuses_a_refer_405() {
    let h = Harness::new("actor-refer-405");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let refer = GoalStep::Refer {
        refer_to: "<sip:charlie@127.0.0.1:5080>".into(),
        authorization: None,
        referred_by: None,
    };
    let refused = |s: &StateInner| {
        s.leg("alice").responses().iter().any(|r| r.cseq_method == "REFER" && r.status == 405)
    };
    let mut call = plan(&alice, &bob, refer, refused);
    call.actors
        .push(ActorSpec { disposition: Disposition::Answer, ..scripted_spec("bob", &bob, vec![]) });
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");

    let sent = |start: &str| {
        let raws =
            h.wire_entries().into_iter().map(|e| String::from_utf8_lossy(&e.raw).to_string());
        raws.filter(|raw| raw.starts_with(start)).collect::<Vec<_>>()
    };
    let refusal = sent("SIP/2.0 405 Method Not Allowed").pop().expect("bob's 405");
    let allow = refusal.lines().find(|l| l.starts_with("Allow:")).expect("a 405 states Allow");
    assert!(!allow.contains("REFER"), "{allow}");
    assert!(sent("NOTIFY ").is_empty(), "a refused REFER forms no subscription");
    h.finish().await;
}
