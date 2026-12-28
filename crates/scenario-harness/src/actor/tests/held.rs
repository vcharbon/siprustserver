//! The held callee ([`Disposition::Held`]): goals ring, send early-dialog
//! requests, and answer; a CANCEL ends it with no goal left owed.

use std::time::Duration;

use sip_message::generators::InDialogMethod;

use super::testkit::{caller_spec, established_phase};
use crate::actor::*;
use crate::{Harness, ANSWER_SDP, OFFER_SDP};

fn held_bob(bob: &crate::Agent, goals: Vec<Goal>) -> ActorSpec {
    ActorSpec {
        role: "bob",
        agent: bob.clone(),
        disposition: Disposition::Held,
        media: MediaState::answer(ANSWER_SDP),
        goals,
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

fn plan(actors: Vec<ActorSpec>, phases: Vec<BarrierPhase>) -> CallPlan {
    CallPlan {
        actors,
        plan: phases,
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
    }
}

/// Two 2xx to `method` requests `role` sent.
fn answered(role: &'static str, method: &'static str, n: usize) -> Barrier {
    Barrier::pred("early_exchanged", move |s| {
        s.leg(role)
            .responses()
            .iter()
            .filter(|f| (200..300).contains(&f.status) && f.cseq_method == method)
            .count()
            >= n
    })
}

/// A held callee rings reliably, waits for the PRACK, sends two UPDATEs on
/// its early dialog, answers, then re-INVITEs and hangs up: its requests
/// number 1, 2, 3, 4 across the confirmation (RFC 3261 §12.2.1.1), which the
/// caller's dialog table judges on every one.
#[tokio::test(start_paused = true)]
async fn a_held_callee_numbers_its_requests_on_across_the_answer() {
    let h = Harness::new("actor-held-early-updates");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let alice_task = {
        let alice = alice.clone();
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut call = alice
                .invite(&bob)
                .with_sdp(OFFER_SDP)
                .with_header("Supported", "100rel")
                .send()
                .await;
            let p183 = call.expect(183).await;
            let mut prack = call.try_prack(&p183).await.expect("alice PRACKs the 183");
            prack.expect(200).await;
            let mut seen = Vec::new();
            for _ in 0..2 {
                let mut update = alice.receive("UPDATE").await;
                seen.push(update.request().cseq().seq());
                update.respond(200, "OK").with_sdp(OFFER_SDP).await;
            }
            call.expect(200).await;
            let _dialog = call.ack().await;
            let mut reinvite = alice.receive("INVITE").await;
            seen.push(reinvite.request().cseq().seq());
            reinvite.respond(200, "OK").with_sdp(OFFER_SDP).await;
            alice.receive("ACK").await;
            let mut bye = alice.receive("BYE").await;
            seen.push(bye.request().cseq().seq());
            bye.respond(200, "OK").await;
            seen
        })
    };

    let confirmed = Barrier::AllConfirmed(&["bob"]);
    let reinvited = Barrier::pred("reinvited", |s| s.leg("bob").reneg_count() >= 3);
    let call = plan(
        vec![held_bob(
            &bob,
            vec![
                Goal::new(Barrier::None, GoalStep::Ring { forks: &[], reliable: true }),
                Goal::new(
                    Barrier::None,
                    GoalStep::EarlyRequest { method: InDialogMethod::Update, fork: None },
                ),
                Goal::new(
                    answered("bob", "UPDATE", 1),
                    GoalStep::EarlyRequest { method: InDialogMethod::Update, fork: None },
                ),
                Goal::new(
                    answered("bob", "UPDATE", 2),
                    GoalStep::Answer { winner: None, loser_late_200: None },
                ),
                Goal::new(confirmed, GoalStep::Reinvite),
                Goal::new(reinvited, GoalStep::Bye),
            ],
        )],
        vec![phase("established", |s| s.leg_at_least("bob", LegPhase::Confirmed))],
    );
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the held call settles, got {verdict:?}");
    let seen = alice_task.await.expect("alice's side");
    let m = crate::Party::Callee.first_cseq();
    assert_eq!(seen, vec![m, m + 1, m + 2, m + 3], "one CSeq sequence across the answer");

    h.finish().await;
}

/// A held callee rings reliably and rejects only once its 183 is PRACKed: a
/// caller that PRACKs late gets the PRACK's 200 first, then the 486, which it
/// ACKs, and the call settles.
#[tokio::test(start_paused = true)]
async fn a_held_callee_rejects_after_its_reliable_provisional_is_pracked() {
    let h = Harness::new("actor-held-reject");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let alice_task = {
        let alice = alice.clone();
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut call = alice
                .invite(&bob)
                .with_sdp(OFFER_SDP)
                .with_header("Supported", "100rel")
                .send()
                .await;
            let p183 = call.expect(183).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut prack = call.try_prack(&p183).await.expect("alice PRACKs the 183");
            prack.expect(200).await;
            call.expect(486).await;
        })
    };

    let call = plan(
        vec![held_bob(
            &bob,
            vec![
                Goal::new(Barrier::None, GoalStep::Ring { forks: &[], reliable: true }),
                Goal::new(Barrier::None, GoalStep::Reject { status: 486, retry_after: None }),
            ],
        )],
        vec![],
    );
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the rejected held call settles, got {verdict:?}");
    alice_task.await.expect("alice's side");

    h.finish().await;
}

/// A held callee's reject carries the header its status requires: a 3xx its
/// Contact, a 401 its challenge, a 415 its Accept (RFC 3261 §21), and a
/// drawn Retry-After its seconds (§20.33).
#[tokio::test(start_paused = true)]
async fn a_reject_carries_the_header_its_status_requires() {
    for (status, retry_after, name, value) in [
        (302, None, "Contact", "sip:moved@192.0.2.9"),
        (401, None, "WWW-Authenticate", "Digest realm="),
        (407, None, "Proxy-Authenticate", "Digest realm="),
        (415, None, "Accept", "application/sdp"),
        (503, Some(120), "Retry-After", "120"),
    ] {
        let h = Harness::new("actor-held-reject-required-header");
        let alice = h.agent("alice", "127.0.0.1:5060").await;
        let bob = h.agent("bob", "127.0.0.1:5070").await;
        let alice_task = {
            let (alice, bob) = (alice.clone(), bob.clone());
            tokio::spawn(async move {
                let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).send().await;
                let fin = call.expect(status).await;
                let image = String::from_utf8_lossy(fin.image()).into_owned();
                let line = image.lines().find(|l| l.starts_with(&format!("{name}:")));
                assert!(line.is_some_and(|l| l.contains(value)), "{status} lacks {name}:\n{image}");
            })
        };
        let call = plan(
            vec![held_bob(
                &bob,
                vec![Goal::new(Barrier::None, GoalStep::Reject { status, retry_after })],
            )],
            vec![],
        );
        let verdict = run_call(call, Duration::from_secs(5)).await;
        assert!(verdict.is_ok(), "the {status} call settles, got {verdict:?}");
        alice_task.await.expect("alice's side");
        h.finish().await;
    }
}

/// A PRACK that reaches a callee after its own non-2xx final names an early
/// dialog the final ended: it draws 481. The caller's PRACK crosses that
/// final, sent before she reads it (RFC 3262 §3).
#[tokio::test(start_paused = true)]
async fn a_prack_after_the_callee_s_reject_draws_481() {
    let h = Harness::new("actor-held-reject-late-prack");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let alice_task = {
        let alice = alice.clone();
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut call = alice
                .invite(&bob)
                .with_sdp(OFFER_SDP)
                .with_header("Supported", "100rel")
                .send()
                .await;
            let p183 = call.expect(183).await;
            let mut prack = call.try_prack(&p183).await.expect("alice PRACKs the 183");
            prack.expect(200).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
            let mut late = call.try_prack(&p183).await.expect("alice PRACKs again");
            late.expect(481).await;
            call.expect(486).await;
        })
    };

    let call = plan(
        vec![held_bob(
            &bob,
            vec![
                Goal::new(Barrier::None, GoalStep::Ring { forks: &[], reliable: true }),
                Goal::new(Barrier::None, GoalStep::Reject { status: 486, retry_after: None }),
            ],
        )],
        vec![],
    );
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the rejected held call settles, got {verdict:?}");
    alice_task.await.expect("alice's side");

    h.finish().await;
}

/// A CANCEL that reaches a held callee before it rang 487s the INVITE and
/// drops the ring and answer goals: the call ends abandoned and settles.
#[tokio::test(start_paused = true)]
async fn a_cancel_before_the_ring_drops_the_held_goals() {
    let h = Harness::new("actor-held-cancelled");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let alice_task = {
        let alice = alice.clone();
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).send().await;
            call.expect(100).await;
            let mut cancel = call.cancel().await;
            cancel.expect(200).await;
            call.expect(487).await;
        })
    };

    let call = plan(
        vec![held_bob(
            &bob,
            vec![
                Goal::new(Barrier::None, GoalStep::Ring { forks: &[], reliable: false })
                    .after(Duration::from_secs(1)),
                Goal::new(Barrier::None, GoalStep::Answer { winner: None, loser_late_200: None })
                    .after(Duration::from_secs(1)),
            ],
        )],
        vec![],
    );
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the cancelled held call settles, got {verdict:?}");
    alice_task.await.expect("alice's side");

    h.finish().await;
}

/// The PRACK that frees a held callee's final and the CANCEL behind it land in
/// one instant: whichever final its goals hold, the callee takes the CANCEL
/// first and 487s the INVITE (RFC 3261 §9.2). Repeated, because task order
/// within one instant must not decide it.
#[tokio::test(start_paused = true)]
async fn a_cancel_landing_with_the_prack_is_processed_before_the_final() {
    let finals = [
        GoalStep::Answer { winner: None, loser_late_200: None },
        GoalStep::Reject { status: 486, retry_after: None },
        GoalStep::Final(HeldFinal { winner: None, status: 200 }),
    ];
    for (i, final_step) in (0..64).flat_map(|i| finals.iter().map(move |f| (i, f.clone()))) {
        let h = Harness::new(format!("actor-held-prack-then-cancel-{i}"));
        let alice = h.agent("alice", "127.0.0.1:5060").await;
        let bob = h.agent("bob", "127.0.0.1:5070").await;
        let alice_task = {
            let (alice, bob) = (alice.clone(), bob.clone());
            tokio::spawn(async move {
                let mut call = alice
                    .invite(&bob)
                    .with_sdp(OFFER_SDP)
                    .with_header("Supported", "100rel")
                    .send()
                    .await;
                let p183 = call.expect(183).await;
                let mut prack = call.try_prack(&p183).await.expect("alice PRACKs the 183");
                let mut cancel = call.cancel().await;
                prack.expect(200).await;
                cancel.expect(200).await;
                call.try_expect(487).await.map(|_| ())
            })
        };
        let label = format!("run {i}, {}", final_step.kind());
        let call = plan(
            vec![held_bob(
                &bob,
                vec![
                    Goal::new(Barrier::None, GoalStep::Ring { forks: &[], reliable: true }),
                    Goal::new(Barrier::None, final_step),
                ],
            )],
            vec![],
        );
        let verdict = run_call(call, Duration::from_secs(5)).await;
        let refused = alice_task.await.expect("alice's side");
        assert!(refused.is_ok(), "{label}: the INVITE must draw 487, got {refused:?}");
        assert!(verdict.is_ok(), "{label}: the cancelled call settles, got {verdict:?}");
        h.finish().await;
    }
}

/// A held callee rings two reliable forks, answers under f2 and then sends
/// f1's late 200 (RFC 3261 §13.2.2.4): neither 200 leaves before f1's PRACK,
/// whose 183 carried SDP (RFC 3262 §3). Alice ACKs both, BYEs the loser, and
/// the call settles.
#[tokio::test(start_paused = true)]
async fn a_held_callee_sends_a_losing_fork_s_late_200_after_its_prack() {
    let h = Harness::new("actor-held-loser-late-200");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let alice_task = {
        let alice = alice.clone();
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut call = alice
                .invite(&bob)
                .with_sdp(OFFER_SDP)
                .with_header("Supported", "100rel")
                .send()
                .await;
            let mut tags = Vec::new();
            for _ in 0..2 {
                let p = call.expect(183).await;
                tags.push(p.to().tag().map(str::to_owned).expect("a fork tag"));
            }
            tags.sort();
            assert_eq!(tags, ["f1", "f2"]);
            let cseq = call.invite_cseq();
            for (tag, pause) in [("f2", 0), ("f1", 1000)] {
                tokio::time::sleep(Duration::from_millis(pause)).await;
                let mut prack = call
                    .send_request(InDialogMethod::Prack)
                    .with_to_tag(tag)
                    .with_rack(&format!("1 {cseq} INVITE"))
                    .send()
                    .await;
                prack.expect(200).await;
            }
            let ok = call.expect(200).await;
            assert_eq!(ok.to().tag(), Some("f2"), "answered under the winner");
            let mut winner = call.ack().await;
            let late = call.expect(200).await;
            assert_eq!(late.to().tag(), Some("f1"), "the late 200 is the loser's");
            let mut loser = call.ack().await;
            loser.bye().await.expect(200).await;
            winner.bye().await.expect(200).await;
        })
    };

    let call = plan(
        vec![held_bob(
            &bob,
            vec![
                Goal::new(Barrier::None, GoalStep::Ring { forks: &["f1", "f2"], reliable: true }),
                Goal::new(
                    Barrier::None,
                    GoalStep::Answer {
                        winner: Some(ForkWinner::Tag("f2")),
                        loser_late_200: Some("f1"),
                    },
                ),
            ],
        )],
        vec![],
    );
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the forked held call settles, got {verdict:?}");
    alice_task.await.expect("alice's side");

    h.finish().await;
}

/// The winner's first 200 is lost: it goes again on its retransmission timer
/// (RFC 3261 §13.3.1.4), and the late loser's 200 leaves only after the
/// winner's ACK, so alice meets the dialogs in the planned order.
#[tokio::test(start_paused = true)]
async fn a_late_loser_s_200_waits_for_the_winner_s_ack() {
    use sip_net_testkit::Fate;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let first = AtomicBool::new(false);
    let fate: sip_net_testkit::SendFate = Arc::new(move |src, _dst, raw| {
        let id = sip_message::sniff::identity(raw);
        let winner_200 = src.port() == 5070
            && id.status == Some(200)
            && id.cseq_method == Some("INVITE")
            && sip_message::sniff::to_tag(raw) == "f1";
        if winner_200 && !first.swap(true, Ordering::SeqCst) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    });
    let h = Harness::with_transit_delay_and_send_fate(
        "actor-held-late-loser-after-ack",
        crate::SIMULATED_TRANSIT_DELAY_MS,
        fate,
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let alice_task = {
        let alice = alice.clone();
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).send().await;
            call.expect(180).await;
            call.expect(180).await;
            let ok = call.expect(200).await;
            assert_eq!(ok.to().tag(), Some("f1"), "the winner's 200 goes again first");
            let mut winner = call.ack().await;
            let late = call.expect(200).await;
            assert_eq!(late.to().tag(), Some("f2"), "the loser's follows the winner's ACK");
            let mut loser = call.ack().await;
            loser.bye().await.expect(200).await;
            winner.bye().await.expect(200).await;
        })
    };
    let call = plan(
        vec![held_bob(
            &bob,
            vec![
                Goal::new(Barrier::None, GoalStep::Ring { forks: &["f1", "f2"], reliable: false }),
                Goal::new(
                    Barrier::None,
                    GoalStep::Answer {
                        winner: Some(ForkWinner::Tag("f1")),
                        loser_late_200: Some("f2"),
                    },
                ),
            ],
        )],
        vec![],
    );
    let verdict = run_call(call, Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the forked held call settles, got {verdict:?}");
    alice_task.await.expect("alice's side");
    h.finish().await;
}

/// An act on the early dialog, timed past the answer, is dropped once the
/// answer confirms the call: the caller goes on to her BYE.
#[tokio::test(start_paused = true)]
async fn an_early_act_the_answer_overtakes_is_dropped() {
    let h = Harness::new("actor-early-act-overtaken").describe("bob answers before alice's INFO");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let confirmed = || Barrier::pred("confirmed", |s| s.leg("alice").was_confirmed());
    let info = GoalStep::EarlyRequest { method: InDialogMethod::Info, fork: None };
    let answer = GoalStep::Answer { winner: None, loser_late_200: None };
    let call = plan(
        vec![
            caller_spec(
                "alice",
                &alice,
                ("bob", bob.clone()),
                vec![
                    Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
                    Goal::new(Barrier::None, info).after(Duration::from_secs(1)).until(confirmed()),
                    Goal::new(confirmed(), GoalStep::Bye),
                ],
            ),
            held_bob(
                &bob,
                vec![
                    Goal::new(Barrier::None, GoalStep::Ring { forks: &[], reliable: false }),
                    Goal::new(Barrier::None, answer).after(Duration::from_millis(300)),
                ],
            ),
        ],
        vec![
            established_phase(),
            phase("hung_up", |s| {
                s.leg_received_method("bob", "BYE") && !s.leg_received_method("bob", "INFO")
            }),
        ],
    );
    let verdict = run_call(call, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "she hangs up without the INFO, got {verdict:?}");
    h.finish().await;
}
