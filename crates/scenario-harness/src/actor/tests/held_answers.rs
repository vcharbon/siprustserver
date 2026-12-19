//! A party's drawn answers ([`Answers`]): a renegotiation answered after a
//! hold or refused, a refusal stating Retry-After retried a bounded number of
//! times (RFC 3261 §14.1), and a PRACK held, yet sent before the final it
//! would overtake (RFC 3262 §4).

use std::time::Duration;

use tokio::time::Instant;

use super::testkit::caller_spec;
use crate::actor::answers::{Answer, Answers, Hold};
use crate::actor::*;
use crate::realcall::InvitePlan;
use crate::{Harness, ANSWER_SDP, OFFER_SDP};

/// Alice calls bob, re-INVITEs once established and hangs up once `done`
/// holds; bob answers as `answers` states.
fn reinvite_plan(
    alice: &crate::Agent,
    bob: &crate::Agent,
    answers: Answers,
    done: fn(&StateInner) -> bool,
) -> CallPlan {
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::AllConfirmed(&["alice", "bob"]), GoalStep::Reinvite),
        Goal::new(Barrier::pred("done", done), GoalStep::Bye),
    ];
    let bob_spec = ActorSpec {
        role: "bob",
        agent: bob.clone(),
        disposition: Disposition::Answer,
        media: MediaState::answer(ANSWER_SDP),
        goals: vec![],
        invite_targets: vec![],
        via: None,
        feed: CtxFeed::default(),
        cseq: None,
        delayed: vec![],
        answers,
        side_acts: Default::default(),
        claim: None,
    };
    CallPlan {
        actors: vec![caller_spec("alice", alice, ("bob", bob.clone()), goals), bob_spec],
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    }
}

#[tokio::test(start_paused = true)]
async fn a_held_reinvite_answer_completes_the_renegotiation_after_its_hold() {
    let h = Harness::new("actor-held-reinvite-answer")
        .describe("bob holds his answer to alice's re-INVITE 2 s, then answers it; the call ends");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let hold = Duration::from_secs(2);
    let answers = Answers { reinvite: Answer { hold, refuse: None }, ..Default::default() };
    let started = Instant::now();
    let renegotiated = |s: &StateInner| s.leg("alice").reneg_count() >= 1;
    let call = reinvite_plan(&alice, &bob, answers, renegotiated);
    let verdict = run_call(call, Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the held renegotiation completes, got {verdict:?}");
    assert!(started.elapsed() >= hold, "the answer waited out its hold");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_reinvite_leaves_the_call_up_to_its_bye() {
    let h = Harness::new("actor-refused-reinvite").describe(
        "bob refuses alice's re-INVITE 488, which asks no retry: her renegotiation ends \
         refused and her BYE follows",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let refuse = Answer { hold: Duration::ZERO, refuse: Some(488) };
    let answers = Answers { reinvite: refuse, ..Default::default() };
    let refused = |s: &StateInner| {
        s.leg("alice").responses().iter().any(|r| r.cseq_method == "INVITE" && r.status == 488)
    };
    let verdict =
        run_call(reinvite_plan(&alice, &bob, answers, refused), Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the refused renegotiation ends the round, got {verdict:?}");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_refusal_bounded_by_its_count_answers_the_next_renegotiation() {
    let h = Harness::new("actor-refusals-bounded").describe(
        "bob refuses alice's first re-INVITE 491 and answers her next one 200; the call ends",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let refuse = Answer { hold: Duration::ZERO, refuse: Some(491) };
    let answers = Answers { reinvite: refuse, refusals: Some(1), ..Default::default() };
    let finals = |s: &StateInner, status: u16| {
        let leg = s.leg("alice");
        let r = leg.responses();
        r.iter().filter(|r| r.cseq_method == "INVITE" && r.status == status).count()
    };
    let refused = move |s: &StateInner| finals(s, 491) == 1 && !s.leg_awaits_own_final("alice");
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::AllConfirmed(&["alice", "bob"]), GoalStep::Reinvite),
        Goal::new(Barrier::pred("refused", refused), GoalStep::Reinvite),
        Goal::new(Barrier::pred("answered", move |s| finals(s, 200) >= 2), GoalStep::Bye),
    ];
    let mut call = reinvite_plan(&alice, &bob, answers, |_| true);
    call.actors[0].goals = goals;
    let verdict = run_call(call, Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the second re-INVITE is answered, got {verdict:?}");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_reinvite_refused_500_every_time_is_retried_three_times() {
    let h = Harness::new("actor-reinvite-retry-bound").describe(
        "bob refuses every re-INVITE 500 with Retry-After: 1; alice retries three times, then \
         gives up and hangs up",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let bob_task = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut invite = bob.receive("INVITE").await;
            invite.respond(200, "OK").with_sdp(ANSWER_SDP).await;
            bob.receive("ACK").await;
            for _ in 0..4 {
                let mut again = bob.receive("INVITE").await;
                again.respond(500, "Server Internal Error").with_header("Retry-After", "1").await;
            }
            bob.receive("BYE").await.respond(200, "OK").await;
        })
    };
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::AllConfirmed(&["alice"]), GoalStep::Reinvite),
        Goal::new(Barrier::pred("gave_up", |s| s.leg("alice").reneg_count() >= 1), GoalStep::Bye),
    ];
    let call = CallPlan {
        actors: vec![caller_spec("alice", &alice, ("bob", bob.clone()), goals)],
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let verdict = run_call(call, Duration::from_secs(20)).await;
    assert!(verdict.is_ok(), "the bounded retries end the round, got {verdict:?}");
    bob_task.await.expect("bob saw the first re-INVITE and three retries, then the BYE");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_held_prack_is_sent_before_the_final_it_would_overtake() {
    let h = Harness::new("actor-held-prack-before-final").describe(
        "alice holds her PRACKs 2 s; bob sends a reliable 183 and his 200 at once: her PRACK \
         leaves before she takes the 200, then her ACK",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let bob_task = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut invite = bob.receive("INVITE").await;
            invite.respond(183, "Session Progress").reliable(1).await;
            invite.respond(200, "OK").with_sdp(ANSWER_SDP).await;
            bob.receive("PRACK").await.respond(200, "OK").await;
            bob.receive("ACK").await;
            bob.receive("BYE").await.respond(200, "OK").await;
        })
    };
    let plan = InvitePlan {
        via: bob.addr,
        from: None,
        to: None,
        ruri: None,
        call_id: None,
        headers: vec![("Supported".into(), "100rel".into())],
        rewrite: Default::default(),
        presentation: Default::default(),
    };
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: Some(plan) }),
        Goal::new(Barrier::AllConfirmed(&["alice"]), GoalStep::Bye),
    ];
    let mut alice_spec = caller_spec("alice", &alice, ("bob", bob.clone()), goals);
    alice_spec.media = MediaState::offer(OFFER_SDP);
    alice_spec.answers =
        Answers { own_prack: Hold::For(Duration::from_secs(2)), ..Default::default() };
    let call = CallPlan {
        actors: vec![alice_spec],
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let verdict = run_call(call, Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    bob_task.await.expect("bob took the PRACK before the ACK");
    h.finish().await;
}

/// Bob answers alice's PRACK only once her UPDATE is in: awaiting the PRACK's
/// 2xx, as a caller does without `early_offer_eager`, she would never send it.
#[tokio::test(start_paused = true)]
async fn an_eager_caller_offers_in_her_early_update_before_her_prack_is_answered() {
    let h = Harness::new("actor-eager-early-update").describe(
        "bob's reliable 183 answers alice's offer; she PRACKs it and offers anew in an UPDATE at \
         once; bob answers the PRACK, then the UPDATE, then her INVITE; she hangs up",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let bob_task = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut invite = bob.receive("INVITE").await;
            invite.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER_SDP).await;
            let mut prack = bob.receive("PRACK").await;
            let mut update = bob.receive("UPDATE").await;
            let offered = update.request().sdp().is_some();
            prack.respond(200, "OK").await;
            update.respond(200, "OK").with_sdp(ANSWER_SDP).await;
            invite.respond(200, "OK").await;
            bob.receive("ACK").await;
            bob.receive("BYE").await.respond(200, "OK").await;
            offered
        })
    };
    let plan = InvitePlan {
        via: bob.addr,
        from: None,
        to: None,
        ruri: None,
        call_id: None,
        headers: vec![("Supported".into(), "100rel".into())],
        rewrite: Default::default(),
        presentation: Default::default(),
    };
    let update = GoalStep::EarlyRequest {
        method: sip_message::generators::InDialogMethod::Update,
        fork: None,
    };
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: Some(plan) }),
        Goal::new(Barrier::pred("rang", |s| s.leg_rang("alice")), update),
        Goal::new(Barrier::AllConfirmed(&["alice"]), GoalStep::Bye),
    ];
    let mut alice_spec = caller_spec("alice", &alice, ("bob", bob.clone()), goals);
    alice_spec.answers = Answers { early_offer_eager: true, ..Default::default() };
    let call = CallPlan {
        actors: vec![alice_spec],
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let verdict = run_call(call, Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    assert!(bob_task.await.expect("the UPDATE came before the PRACK's 200"), "it made an offer");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn no_renegotiation_of_its_own_starts_while_the_peers_is_held() {
    let h = Harness::new("actor-no-retry-while-holding").describe(
        "glare: alice holds bob's re-INVITE 2 s; her retry waits until his is answered and ACKed",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let both_confirmed = Barrier::AllConfirmed(&["alice", "bob"]);
    let both_reneged = Barrier::pred("glare_resolved", |s| {
        s.leg("alice").reneg_count() >= 1 && s.leg("bob").reneg_count() >= 1
    });
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(both_confirmed.clone(), GoalStep::Reinvite),
        Goal::new(both_reneged, GoalStep::Bye),
    ];
    let mut alice_spec = caller_spec("alice", &alice, ("bob", bob.clone()), goals);
    alice_spec.answers = Answers {
        reinvite: Answer { hold: Duration::from_secs(2), refuse: None },
        ..Default::default()
    };
    let bob_spec = ActorSpec {
        role: "bob",
        agent: bob.clone(),
        disposition: Disposition::RingThenAnswer { ring: Duration::from_millis(100) },
        media: MediaState::answer(ANSWER_SDP),
        goals: vec![Goal::new(both_confirmed, GoalStep::Reinvite)],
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
        actors: vec![alice_spec, bob_spec],
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let verdict = run_call(call, Duration::from_secs(30)).await;
    let alice_invites = h
        .wire_entries()
        .iter()
        .filter(|e| e.reemit.is_none() && e.from.to_string() == "127.0.0.1:5060")
        .filter(|e| e.raw.starts_with(b"INVITE "))
        .count();
    assert!(verdict.is_ok(), "{verdict:?}");
    assert_eq!(alice_invites, 3, "initial + glare re-INVITE + one retry after her hold ends");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_refusal_asking_no_retry_spends_none_of_the_next_renegotiations_retries() {
    let h = Harness::new("actor-retry-budget-per-round").describe(
        "a re-INVITE refused 488, then one refused 500 with Retry-After four times: the second \
         takes its three retries",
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
            first.respond(488, "Not Acceptable Here").await;
            for _ in 0..4 {
                let mut again = bob.receive("INVITE").await;
                again.respond(500, "Server Internal Error").with_header("Retry-After", "1").await;
            }
            bob.receive("BYE").await.respond(200, "OK").await;
        })
    };
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::AllConfirmed(&["alice"]), GoalStep::Reinvite),
        Goal::new(
            Barrier::pred("first_refused", |s| s.leg("alice").reneg_count() >= 1),
            GoalStep::Reinvite,
        ),
        Goal::new(Barrier::pred("gave_up", |s| s.leg("alice").reneg_count() >= 2), GoalStep::Bye),
    ];
    let call = CallPlan {
        actors: vec![caller_spec("alice", &alice, ("bob", bob.clone()), goals)],
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let verdict = run_call(call, Duration::from_secs(30)).await;
    assert!(verdict.is_ok(), "{verdict:?}");
    bob_task.await.expect("the second renegotiation took its three retries");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_retried_round_refused_488_leaves_the_next_round_its_retries() {
    let h = Harness::new("actor-retry-budget-after-retried-488").describe(
        "a re-INVITE refused 491, retried and refused 488; then one refused 500 with \
         Retry-After four times: the second takes its three retries",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let bob_task = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut invite = bob.receive("INVITE").await;
            invite.respond(200, "OK").with_sdp(ANSWER_SDP).await;
            bob.receive("ACK").await;
            let mut glare = bob.receive("INVITE").await;
            glare.respond(491, "Request Pending").await;
            let mut retried = bob.receive("INVITE").await;
            retried.respond(488, "Not Acceptable Here").await;
            for _ in 0..4 {
                let mut again = bob.receive("INVITE").await;
                again.respond(500, "Server Internal Error").with_header("Retry-After", "1").await;
            }
            bob.receive("BYE").await.respond(200, "OK").await;
        })
    };
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::AllConfirmed(&["alice"]), GoalStep::Reinvite),
        Goal::new(
            Barrier::pred("first_refused", |s| s.leg("alice").reneg_count() >= 1),
            GoalStep::Reinvite,
        ),
        Goal::new(Barrier::pred("gave_up", |s| s.leg("alice").reneg_count() >= 2), GoalStep::Bye),
    ];
    let call = CallPlan {
        actors: vec![caller_spec("alice", &alice, ("bob", bob.clone()), goals)],
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let verdict = run_call(call, Duration::from_secs(60)).await;
    assert!(verdict.is_ok(), "{verdict:?}");
    bob_task.await.expect("the second renegotiation took its three retries");
    h.finish().await;
}
