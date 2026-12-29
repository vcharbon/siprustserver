use std::time::Duration;

use crate::actor::*;
use crate::{Harness, ANSWER_SDP, OFFER_SDP};

/// A CANCEL×200 crossing plan (C2/E5): alice INVITEs, CANCELs after
/// `cancel_after` (gated on ringing), and BYEs-if-confirmed once the race
/// resolves; bob rings then answers after `ring`. Varying `cancel_after`
/// vs `ring` by one transit quantum pins each branch deterministically.
fn cancel_crossing_plan(
    alice: &crate::Agent,
    bob: &crate::Agent,
    ring: Duration,
    cancel_after: Duration,
) -> CallPlan {
    let ringing = |s: &StateInner| s.leg("alice").rang();
    CallPlan {
        actors: vec![
            ActorSpec {
                role: "alice",
                agent: alice.clone(),
                disposition: Disposition::Caller,
                media: MediaState::offer(OFFER_SDP),
                goals: vec![
                    Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
                    Goal::new(
                        Barrier::pred("ringing", ringing),
                        GoalStep::Cancel { stated: Vec::new() },
                    )
                    .after(cancel_after),
                ],
                invite_targets: vec![("bob", bob.clone())],
                via: None,
                feed: CtxFeed::default(),

                cseq: None,
                delayed: vec![],
                answers: Default::default(),
                side_acts: Default::default(),
                claim: None,
            },
            ActorSpec {
                role: "bob",
                agent: bob.clone(),
                disposition: Disposition::RingThenAnswer { ring },
                media: MediaState::answer(ANSWER_SDP),
                // The teardown rides BOB (branch-conditional): the guard
                // holds once bob has RESOLVED (Confirmed, or the monotone
                // Terminated after a 487); ByeIfConfirmed BYEs the winning
                // dialog or no-ops on the cancelled one. Alice keeps only
                // [Invite, Cancel] so a 487 never trips her incidental-
                // failure WrongStatus path (it stays a clean terminal that
                // the race's accepted endings read).
                goals: vec![Goal::new(
                    Barrier::pred("bob_resolved", |s| s.leg_at_least("bob", LegPhase::Confirmed)),
                    GoalStep::ByeIfConfirmed,
                )],
                invite_targets: vec![],
                via: None,
                feed: CtxFeed::default(),

                cseq: None,
                delayed: vec![],
                answers: Default::default(),
                side_acts: Default::default(),
                claim: None,
            },
        ],
        plan: vec![],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
    }
}

/// C2/E5 branch — CANCEL WINS: alice CANCELs well before bob's answer timer
/// fires (cancel_after < ring − 2·transit), so bob 487s the held INVITE. The
/// call reaches a clean terminal (both legs terminated, alice ACKs the 487)
/// and its accepted endings read it as `abandoned`.
#[tokio::test(start_paused = true)]
async fn cancel_answer_crossing_cancel_wins() {
    let h = Harness::new("actor-cancel-wins").describe(
        "C2/E5: alice CANCELs at 2ms, bob answers at 20ms — the CANCEL wins, \
         bob 487s the INVITE; the branch oracle maps it to the abandoned \
         terminal",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let call =
        cancel_crossing_plan(&alice, &bob, Duration::from_millis(20), Duration::from_millis(2));
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the CANCEL-wins call must reach a clean terminal, got {verdict:?}");
    // The observed 487 → the `abandoned` branch: pinned by
    // `either_branch_of_the_race_is_its_accepted_ending`.
    h.finish().await;
}

/// C2/E5 branch — 200 WINS (the true crossing): alice CANCELs just AFTER
/// bob's answer timer fires (cancel_after > ring), so bob has already sent
/// the 200 when the CANCEL arrives. Per §9.2 bob 200s the CANCEL and ignores
/// it (the confirmed dialog survives); alice ACKs the crossed 200, bob BYEs
/// the winning dialog, and the call tears down OK.
#[tokio::test(start_paused = true)]
async fn cancel_answer_crossing_answer_wins() {
    let h = Harness::new("actor-answer-wins").describe(
        "C2/E5: alice CANCELs at 20ms, bob answers at 5ms — the 200 crossed \
         the CANCEL; bob ignores the late CANCEL (§9.2), alice ACKs the 200, \
         the winning dialog tears down OK",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let call =
        cancel_crossing_plan(&alice, &bob, Duration::from_millis(5), Duration::from_millis(20));
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the 200-wins call must confirm and tear down OK, got {verdict:?}");

    h.finish().await;
}

/// A CANCEL delivered to the callee in the same instant its answer timer fires
/// (a 5 ms hop, the CANCEL sent one ring less the 180's round trip after the
/// 180 lands, so one ring after the INVITE reached the callee): the callee
/// reacts to the CANCEL first, 200s it and 487s the INVITE, and never sends a
/// 2xx for the cancelled INVITE (RFC 3261 §9.2). Repeated, because task order
/// within one instant must not decide it. This pins the in-process ordering
/// only: over a real network a CANCEL not yet received when the timer fires
/// makes a genuine crossing, which the caller's `answered_despite_cancel`
/// branch handles.
#[tokio::test(start_paused = true)]
async fn a_cancel_landing_with_the_answer_timer_is_processed_first() {
    for i in 0..16 {
        let h = Harness::with_transit_delay(format!("actor-cancel-with-timer-{i}"), 5);
        let alice = h.agent("alice", "127.0.0.1:5060").await;
        let bob = h.agent("bob", "127.0.0.1:5070").await;
        let ring = Duration::from_millis(20);
        let obs = ObservedState::new();
        let ctx = crate::realcall::CallCtx::new();
        let call = cancel_crossing_plan(&alice, &bob, ring, ring - Duration::from_millis(10));
        let verdict = run_call_with(call, obs.clone(), &ctx, Duration::from_secs(5), None).await;
        assert!(verdict.is_ok(), "run {i}: {verdict:?}");
        assert!(
            obs.with_snapshot(|s| s.leg_ref("alice").is_some_and(|l| l.saw_final(487))),
            "run {i}: the CANCEL must win over the answer timer"
        );
        h.finish().await;
    }
}

/// The same race on a multi-threaded runtime and the real clock, where the
/// schedule varies from run to run: whichever side wins, the call settles,
/// and the callee never answers 2xx after a CANCEL it received (the RFC audit
/// at `finish` gates on it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn a_cancel_racing_the_answer_timer_across_threads_stays_rfc_clean() {
    for i in 0..6 {
        let h = Harness::with_transit_delay(format!("actor-cancel-timer-mt-{i}"), 2);
        let alice = h.agent("alice", "127.0.0.1:5060").await;
        let bob = h.agent("bob", "127.0.0.1:5070").await;
        let ring = Duration::from_millis(10);
        let call = cancel_crossing_plan(&alice, &bob, ring, ring - Duration::from_millis(10));
        let verdict = run_call(call, Duration::from_secs(5)).await;
        assert!(verdict.is_ok(), "run {i}: {verdict:?}");
        h.finish().await;
    }
}

/// What a callee was to ask of the dialog goes with it: his re-INVITE is
/// dropped though the CANCEL reaches him as its gate opens.
#[tokio::test(start_paused = true)]
async fn a_cancelled_callee_drops_what_he_was_to_ask_of_the_dialog() {
    let h = Harness::with_transit_delay("actor-cancel-drops-goals", 1)
        .describe("alice CANCELs at 2ms the call bob would answer at 20ms, then re-INVITE");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let mut call =
        cancel_crossing_plan(&alice, &bob, Duration::from_millis(20), Duration::from_millis(2));
    let resolved = Barrier::pred("resolved", |s| s.leg_at_least("bob", LegPhase::Confirmed));
    call.actors[1].goals = vec![Goal::new(resolved, GoalStep::Reinvite)];
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the cancelled call ends clean, got {verdict:?}");
    h.finish().await;
}

/// A callee told to answer on the CANCEL sends its 2xx where the CANCEL would
/// have drawn the 487, as an answer that crossed it, and the call goes on to a
/// BYE.
#[tokio::test(start_paused = true)]
async fn an_answer_on_the_cancel_takes_the_place_of_the_487() {
    let h = Harness::with_transit_delay("actor-answer-on-cancel", 1).describe(
        "alice CANCELs at 2ms, bob would answer at 20ms: told to answer on the CANCEL he \
         200s the INVITE at once and she hangs up",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let mut call =
        cancel_crossing_plan(&alice, &bob, Duration::from_millis(20), Duration::from_millis(2));
    call.actors[1].answers.answer_on_cancel = true;
    let answered = Barrier::pred("answered", |s| s.leg_at_least("alice", LegPhase::Confirmed));
    call.actors[0].goals.push(Goal::new(answered, GoalStep::ByeIfConfirmed));
    call.actors[1].waivers().into_iter().for_each(|scope| h.waive(scope));
    let obs = ObservedState::new();
    let ctx = crate::realcall::CallCtx::new();
    let verdict = run_call_with(call, obs.clone(), &ctx, Duration::from_secs(5), None).await;
    assert!(verdict.is_ok(), "the answered call hangs up, got {verdict:?}");
    assert!(obs.with_snapshot(|s| s.leg("alice").was_confirmed()), "answered, not refused 487");
    h.finish().await;
}

/// No-answer machinery: a `RingThenSilent` callee emits its 180 then holds the
/// INVITE server txn with NO answer ever scheduled — the peer's CANCEL (in
/// production, the SUT's no-answer timer firing) releases the held txn as a
/// `487`, the leg terminates, and the reject-final obligation closes on the
/// hop-ACK: a clean settle, no leaked server txn. SUT-less pin of the
/// silent primary a no-answer-triggered failover composes with.
#[tokio::test(start_paused = true)]
async fn ring_then_silent_487s_on_cancel_and_settles() {
    let h = Harness::new("actor-ring-then-silent").describe(
        "bob rings then stays silent (held INVITE txn, no answer ever); \
         alice CANCELs — standing in for the SUT's no-answer timer — bob \
         487s the held txn and both legs settle cleanly",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let ringing = |s: &StateInner| s.leg("alice").rang();
    let call = CallPlan {
        actors: vec![
            ActorSpec {
                role: "alice",
                agent: alice.clone(),
                disposition: Disposition::Caller,
                media: MediaState::offer(OFFER_SDP),
                goals: vec![
                    Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
                    // The stand-in for the SUT's no-answer timer: CANCEL a
                    // while after the ring (bob would ring forever).
                    Goal::new(
                        Barrier::pred("ringing", ringing),
                        GoalStep::Cancel { stated: Vec::new() },
                    )
                    .after(Duration::from_millis(500)),
                ],
                invite_targets: vec![("bob", bob.clone())],
                via: None,
                feed: CtxFeed::default(),

                cseq: None,
                delayed: vec![],
                answers: Default::default(),
                side_acts: Default::default(),
                claim: None,
            },
            ActorSpec {
                role: "bob",
                agent: bob.clone(),
                disposition: Disposition::RingThenSilent,
                media: MediaState::none(),
                goals: vec![],
                invite_targets: vec![],
                via: None,
                feed: CtxFeed::default(),

                cseq: None,
                delayed: vec![],
                answers: Default::default(),
                side_acts: Default::default(),
                claim: None,
            },
        ],
        plan: vec![phase("ringing", ringing)],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
    };

    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(
        verdict.is_ok(),
        "the CANCELled silent ring must settle cleanly (487 + hop-ACK), got {verdict:?}"
    );
    h.finish().await;
}

/// The caller's leg after a crossing attempt, from its response log in
/// arrival order (`(status, CSeq method)`) and its establishing final, if any.
fn caller_saw(responses: &[(u16, &str)], final_status: Option<u16>) -> ObservedState {
    caller_saw_losing(responses, final_status, &[])
}

/// One response to her `cseq_method` request the loss model dropped on its
/// way to the caller: folded in once she had observed `folded_after`
/// responses, the network having delivered her `arrived_before` first.
#[derive(Clone, Copy)]
struct LostToAlice {
    folded_after: usize,
    status: u16,
    cseq_method: &'static str,
    sdp: bool,
    arrived_before: &'static [(u16, &'static str)],
}

/// [`caller_saw`], the loss model dropping each of `lost` on its way to
/// her, in that order.
fn caller_saw_losing(
    responses: &[(u16, &str)],
    final_status: Option<u16>,
    lost: &[LostToAlice],
) -> ObservedState {
    let obs = ObservedState::new();
    let now = tokio::time::Instant::now();
    obs.record(Observation::LegEarly { leg: "alice" }, now);
    let drop_after = |observed: usize| {
        for l in lost.iter().filter(|l| l.folded_after == observed) {
            lost_response_to_alice(&obs, (l.status, l.cseq_method), l.sdp, l.arrived_before);
        }
    };
    for (observed, &(status, method)) in responses.iter().enumerate() {
        drop_after(observed);
        let fact = ResponseFact {
            status,
            reason: String::new(),
            cseq_method: method.into(),
            body_len: 0,
            body_is_sdp: false,
            early_tag: None,
            typed: None,
        };
        obs.record(Observation::LegResponse { leg: "alice", fact }, now);
    }
    drop_after(responses.len());
    if let Some(status) = final_status {
        obs.record(Observation::LegFinal { leg: "alice", status, reason: String::new() }, now);
    }
    obs.record(Observation::LegTerminated { leg: "alice" }, now);
    obs
}

/// The race's accepted endings read the observed outcome: a caller that saw
/// the 487 ended `abandoned`; a caller whose INVITE drew its 2xx before her
/// CANCEL drew its 200 (a true crossing) ended `answered_despite_cancel`.
#[tokio::test]
async fn either_branch_of_the_race_is_its_accepted_ending() {
    let expect = Expect::of(&[Branch::ANSWERED_DESPITE_CANCEL, Branch::ABANDONED]);
    let won = caller_saw(&[(180, "INVITE"), (200, "CANCEL"), (487, "INVITE")], Some(487));
    let v = verdict(expect, CallVerdict::Ok, &won, "alice");
    assert_eq!(v.branch(), Some("abandoned"), "cancel-wins, got {v:?}");
    let crossed = caller_saw(&[(180, "INVITE"), (200, "INVITE"), (200, "CANCEL")], None);
    let v = verdict(expect, CallVerdict::Ok, &crossed, "alice");
    assert_eq!(v.branch(), Some("answered_despite_cancel"), "answer-wins, got {v:?}");
}

/// A true crossing whose CANCEL was lost and retransmitted after the server
/// had already answered the INVITE and deleted its transaction: the retransmit
/// draws a 481 (RFC 3261 §9.2), and the call is still the crossing.
#[tokio::test]
async fn a_crossing_whose_cancel_draws_481_is_answered_despite_cancel() {
    let expect = Expect::of(&[Branch::ANSWERED_DESPITE_CANCEL, Branch::ABANDONED]);
    let crossed = caller_saw(&[(180, "INVITE"), (200, "INVITE"), (481, "CANCEL")], None);
    crossed.record(Observation::CancelSent { leg: "alice" }, tokio::time::Instant::now());
    let v = verdict(expect, CallVerdict::Ok, &crossed, "alice");
    assert_eq!(v.branch(), Some("answered_despite_cancel"), "got {v:?}");
}

/// The 2xx reached the caller before her CANCEL left: she sent none, was
/// answered, and hung up. That is the `answered_before_cancel` ending; the
/// same log with a CANCEL sent and never answered is no accepted ending.
#[tokio::test]
async fn an_answer_before_the_cancel_left_is_answered_before_cancel() {
    let expect = Expect::of(&[
        Branch::ANSWERED_DESPITE_CANCEL,
        Branch::ANSWERED_BEFORE_CANCEL,
        Branch::ABANDONED,
    ]);
    let answered = caller_saw(&[(180, "INVITE"), (200, "INVITE")], None);
    let v = verdict(expect, CallVerdict::Ok, &answered, "alice");
    assert_eq!(v.branch(), Some("answered_before_cancel"), "got {v:?}");
    let sent = caller_saw(&[(180, "INVITE"), (200, "INVITE")], None);
    sent.record(Observation::CancelSent { leg: "alice" }, tokio::time::Instant::now());
    let v = verdict(expect, CallVerdict::Ok, &sent, "alice");
    assert!(!v.is_success(), "a CANCEL that drew no final, got {v:?}");
}

/// A server that ignores the CANCEL is no crossing: the caller's CANCEL drew
/// no final at all, or drew its 200 and the INVITE still drew a 2xx after it
/// (RFC 3261 §9.2). Neither is an accepted ending.
#[tokio::test]
async fn a_server_ignoring_the_cancel_is_no_accepted_ending() {
    let expect = Expect::of(&[Branch::ANSWERED_DESPITE_CANCEL, Branch::ABANDONED]);
    let dropped = caller_saw(&[(180, "INVITE"), (200, "INVITE")], None);
    dropped.record(Observation::CancelSent { leg: "alice" }, tokio::time::Instant::now());
    let v = verdict(expect, CallVerdict::Ok, &dropped, "alice");
    assert!(!v.is_success(), "a CANCEL that drew no final, got {v:?}");
    let ignored = caller_saw(&[(180, "INVITE"), (200, "CANCEL"), (200, "INVITE")], None);
    let v = verdict(expect, CallVerdict::Ok, &ignored, "alice");
    assert!(!v.is_success(), "a 2xx after the CANCEL's 200, got {v:?}");
}

/// What the loss model dropped on its way to the caller, as the load lane
/// folds it in: a response to her INVITE of `status`, with SDP or not, the
/// network having delivered her `arrived_before` first.
fn lost_to_alice(obs: &ObservedState, status: u16, sdp: bool, arrived_before: &[(u16, &str)]) {
    lost_response_to_alice(obs, (status, "INVITE"), sdp, arrived_before);
}

/// [`lost_to_alice`], a response of any `(status, CSeq method)`.
fn lost_response_to_alice(
    obs: &ObservedState,
    (status, cseq_method): (u16, &str),
    sdp: bool,
    arrived_before: &[(u16, &str)],
) {
    let message = crate::realcall::LostMessage {
        leg: None,
        inbound: true,
        method: None,
        status: Some(status),
        cseq_method: cseq_method.to_string(),
        sdp,
        reliable: false,
        to_tag: String::new(),
        call_id: "c".to_string(),
        from_tag: "a".to_string(),
        cseq: 1,
        arrived_before: arrived_before.iter().map(|(s, m)| (*s, m.to_string())).collect(),
    };
    obs.record(Observation::Lost { leg: "alice", message }, tokio::time::Instant::now());
}

/// What the caller saw of a CANCEL crossing a server's 2xx: her 180, her
/// CANCEL's 200, then the 2xx.
const CROSSING_LOG: [(u16, &str); 3] = [(180, "INVITE"), (200, "CANCEL"), (200, "INVITE")];

/// The 2xx to her INVITE dropped on its way to the caller once her 180 had
/// arrived, folded in after she read it.
const ANSWER_LOST_AFTER_RINGING: LostToAlice = LostToAlice {
    folded_after: 1,
    status: 200,
    cseq_method: "INVITE",
    sdp: false,
    arrived_before: &[(180, "INVITE")],
};

/// A 2xx that reached the caller only after her CANCEL's 200, its earlier
/// copy dropped on the way before that 200 arrived: the server had answered
/// before, so the call is the crossing. Without a lost 2xx it stays a server
/// ignoring the CANCEL.
#[tokio::test]
async fn a_2xx_whose_first_copy_was_lost_before_the_cancel_final_is_the_crossing() {
    let expect = Expect::of(&[Branch::ANSWERED_DESPITE_CANCEL, Branch::ABANDONED]);
    let lost = caller_saw_losing(&CROSSING_LOG, None, &[ANSWER_LOST_AFTER_RINGING]);
    let v = verdict(expect, CallVerdict::Ok, &lost, "alice");
    assert_eq!(v.branch(), Some("answered_despite_cancel"), "got {v:?}");
    let not_lost = LostToAlice { status: 183, sdp: true, ..ANSWER_LOST_AFTER_RINGING };
    let not_lost = caller_saw_losing(&CROSSING_LOG, None, &[not_lost]);
    assert!(!verdict(expect, CallVerdict::Ok, &not_lost, "alice").is_success());
}

/// A server that ignored the CANCEL, its late 2xx's first copy dropped only
/// after the CANCEL's 200 had reached her, answered after that 200: no
/// crossing, no accepted ending. The drop's place in the network's arrival
/// order decides, not when it was folded in: a drop the network noted
/// before she read the CANCEL's 200, that 200 having arrived first, is no
/// crossing either.
#[tokio::test]
async fn a_2xx_first_lost_after_the_cancel_final_is_no_crossing() {
    let expect = Expect::of(&[Branch::ANSWERED_DESPITE_CANCEL, Branch::ABANDONED]);
    let after_cancel_final: &[(u16, &str)] = &[(180, "INVITE"), (200, "CANCEL")];
    for folded_after in [2, 1] {
        let lost = LostToAlice {
            folded_after,
            arrived_before: after_cancel_final,
            ..ANSWER_LOST_AFTER_RINGING
        };
        let late = caller_saw_losing(&CROSSING_LOG, None, &[lost]);
        let v = verdict(expect, CallVerdict::Ok, &late, "alice");
        assert!(!v.is_success(), "folded after {folded_after}: a late 2xx, got {v:?}");
    }
}

/// The server's 200 to her CANCEL and its later 2xx to her INVITE both lose
/// their first copy on the way, once her 180 had arrived: the server sent
/// the CANCEL's final first, so it ignored the CANCEL, no accepted ending,
/// though no CANCEL final had arrived when the 2xx was dropped. The same two
/// drops with the 2xx first are the crossing.
#[tokio::test]
async fn a_2xx_dropped_after_a_dropped_cancel_final_is_no_crossing() {
    let expect = Expect::of(&[Branch::ANSWERED_DESPITE_CANCEL, Branch::ABANDONED]);
    let cancel_final_lost = LostToAlice { cseq_method: "CANCEL", ..ANSWER_LOST_AFTER_RINGING };
    let ignored = [cancel_final_lost, ANSWER_LOST_AFTER_RINGING];
    let ignored = caller_saw_losing(&CROSSING_LOG, None, &ignored);
    let v = verdict(expect, CallVerdict::Ok, &ignored, "alice");
    assert!(!v.is_success(), "the CANCEL's final was sent first, got {v:?}");
    let crossed = [ANSWER_LOST_AFTER_RINGING, cancel_final_lost];
    let crossed = caller_saw_losing(&CROSSING_LOG, None, &crossed);
    let v = verdict(expect, CallVerdict::Ok, &crossed, "alice");
    assert_eq!(v.branch(), Some("answered_despite_cancel"), "the 2xx was sent first, got {v:?}");
}

/// A refusal after early media whose provisional with SDP the loss model
/// dropped on its way to the caller is the early-media refusal; one whose
/// lost provisional carried no SDP is not.
#[tokio::test]
async fn a_lost_early_media_provisional_still_makes_the_early_media_refusal() {
    let expect = Expect::one(Branch::early_media_rejected(603));
    let lost = caller_saw(&[(603, "INVITE")], Some(603));
    lost_to_alice(&lost, 183, true, &[]);
    let v = verdict(expect, CallVerdict::Ok, &lost, "alice");
    assert_eq!(v.branch(), Some("early_media_rejected"), "got {v:?}");
    let no_sdp = caller_saw(&[(603, "INVITE")], Some(603));
    lost_to_alice(&no_sdp, 180, false, &[]);
    assert!(!verdict(expect, CallVerdict::Ok, &no_sdp, "alice").is_success());
}

/// The start line of each datagram `from` sent, in send order.
fn lines_from(h: &Harness, from: std::net::SocketAddr) -> Vec<String> {
    h.wire_entries()
        .iter()
        .filter(|e| e.from == from)
        .map(|e| String::from_utf8_lossy(&e.raw).lines().next().unwrap_or_default().to_string())
        .collect()
}

/// A callee whose `ring_on_cancel` states 180 answers the CANCEL of its
/// ringing INVITE 200, then rings once more, then 487s the INVITE; the call
/// still ends abandoned.
#[tokio::test(start_paused = true)]
async fn a_callee_ringing_on_cancel_sends_its_provisional_between_the_200_and_the_487() {
    let h = Harness::new("actor-ring-on-cancel").describe(
        "alice CANCELs at 2ms, bob (answer at 500ms) states ring_on_cancel 180: \
         bob sends 200 (CANCEL), 180, 487 in that order",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let mut call =
        cancel_crossing_plan(&alice, &bob, Duration::from_millis(500), Duration::from_millis(2));
    call.actors[1].answers.ring_on_cancel = Some(180);
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the call must reach a clean terminal, got {verdict:?}");
    let sent = lines_from(&h, bob.addr());
    let at = |prefix: &str| sent.iter().rposition(|l| l.starts_with(prefix));
    let (ok, ring, refused) = (at("SIP/2.0 200"), at("SIP/2.0 180"), at("SIP/2.0 487"));
    assert!(ok.is_some() && ok < ring && ring < refused, "bob sent {sent:?}");
    h.finish().await;
}

/// Without `ring_on_cancel` the CANCEL's 487 follows its 200 with nothing
/// between them.
#[tokio::test(start_paused = true)]
async fn a_callee_without_ring_on_cancel_sends_no_provisional_after_the_cancel() {
    let h = Harness::new("actor-no-ring-on-cancel");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let call =
        cancel_crossing_plan(&alice, &bob, Duration::from_millis(500), Duration::from_millis(2));
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "got {verdict:?}");
    let sent = lines_from(&h, bob.addr());
    let ok = sent.iter().position(|l| l.starts_with("SIP/2.0 200")).expect("bob 200s the CANCEL");
    assert_eq!(sent[ok + 1], "SIP/2.0 487 Request Terminated", "bob sent {sent:?}");
    h.finish().await;
}

/// The statuses of `from`'s finals to its INVITE, each with its To-tag, in
/// send order.
fn invite_finals(h: &Harness, from: std::net::SocketAddr) -> Vec<(u16, String)> {
    h.wire_entries()
        .iter()
        .filter(|e| e.from == from)
        .filter_map(|e| {
            let id = sip_message::sniff::identity(&e.raw);
            let status = id.status.filter(|s| *s >= 200 && id.cseq_method == Some("INVITE"))?;
            Some((status, id.to_tag.unwrap_or_default().to_string()))
        })
        .collect()
}

/// A forking callee owing a losing fork's late 200 takes the CANCEL between
/// its winner's 200 and that 200's ACK: the INVITE is cancelled, so the losing
/// fork sends no 2xx (RFC 3261 §9.2).
#[tokio::test(start_paused = true)]
async fn a_cancel_taken_after_the_winner_s_200_leaves_the_loser_without_its_own() {
    let h = Harness::new("actor-cancel-before-late-loser");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let ring = Duration::from_millis(10);
    let mut call = cancel_crossing_plan(&alice, &bob, ring, Duration::from_millis(9));
    call.actors[1].disposition = Disposition::ForkingRing {
        tags: &["f1", "f2"],
        winner: ForkWinner::Tag("f2"),
        ring,
        reliable: false,
        loser_late_200: Some("f1"),
    };
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the 200-wins call must confirm and tear down OK, got {verdict:?}");
    let sent = lines_from(&h, alice.addr());
    let at = |method: &str| sent.iter().position(|l| l.starts_with(method));
    assert!(at("CANCEL").is_some() && at("CANCEL") < at("ACK"), "alice sent {sent:?}");
    assert_eq!(invite_finals(&h, bob.addr()), [(200, "f2".to_string())]);
    h.finish().await;
}
