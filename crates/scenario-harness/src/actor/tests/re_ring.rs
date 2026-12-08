//! A callee whose ringing provisional the loss model dropped rings again.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_message::sniff;
use sip_net_testkit::{Fate, RecordedSipEntry, SendFate};

use super::testkit::{caller_spec, scripted_spec};
use crate::actor::*;
use crate::realcall::{CallCtx, CallEnv, Challenge, ChallengeResponder, LostMessage};
use crate::{Agent, Harness, OFFER_SDP, SIMULATED_TRANSIT_DELAY_MS};

/// The caller's first CSeq: its INVITE's.
const C: u32 = crate::Party::Caller.first_cseq();

/// Bob rings then stays silent; the call's loss notes report his 180 lost
/// on send, though the fabric delivered it. He rings again, so alice hears a
/// second 180 and CANCELs on it: the call ends `abandoned`. Without the
/// second ring she waits until the step timeout.
#[tokio::test(start_paused = true)]
async fn a_silent_callee_whose_ring_was_lost_rings_again() {
    let h = Harness::new("actor-re-ring");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Corr", "t");
    let rang_twice =
        |s: &StateInner| s.leg("alice").responses().iter().filter(|f| f.status == 180).count() >= 2;
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::pred("rang_twice", rang_twice), GoalStep::Cancel { stated: vec![] }),
    ];
    let mut silent = scripted_spec("bob", &bob, vec![]);
    silent.disposition = Disposition::RingThenSilent;
    let call = ActorCall::new(
        vec![caller_spec("alice", &alice, ("bob", bob.clone()), goals), silent],
        vec![],
        SettleBarrier::default_ceiling(),
        Expect::one(Branch::ABANDONED),
    );
    let ctx = CallCtx::new();
    let note_the_ring_lost = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let ring = rings_sent(&h, &bob).remove(0);
        let id = sniff::identity(&ring.raw);
        ctx.loss_notes().note(LostMessage {
            leg: Some("bob".to_string()),
            inbound: false,
            method: None,
            status: Some(180),
            cseq_method: "INVITE".to_string(),
            sdp: false,
            call_id: id.call_id.unwrap_or_default().to_string(),
            from_tag: sniff::from_tag(&ring.raw),
            cseq: id.cseq.unwrap_or_default(),
            reliable: false,
            to_tag: id.to_tag.unwrap_or_default().to_string(),
            arrived_before: vec![],
        });
    };
    let (verdict, ()) = tokio::join!(run_built_actor_call(call, &env, &ctx), note_the_ring_lost);
    assert_eq!(verdict.branch(), Some("abandoned"), "{verdict:?}");
    h.finish().await;
}

/// How long a callee rings before it answers: off every multiple of T1, so
/// no re-ring falls on the answer's instant.
const RING_FOR: Duration = Duration::from_millis(2200);

/// More copies of the ring than a call ringing [`RING_FOR`] sends at one
/// copy per T1: the fabric loses this many, then delivers.
const LOST_RINGS: usize = 50;

/// The fabric loses the first [`LOST_RINGS`] provisionals above 100 that
/// `callee` sends, and delivers every other datagram.
fn lose_the_rings_of(callee: SocketAddr) -> SendFate {
    lose_rings_of(callee, LOST_RINGS)
}

/// The fabric loses the first `n` provisionals above 100 that `callee`
/// sends, and delivers every other datagram.
fn lose_rings_of(callee: SocketAddr, n: usize) -> SendFate {
    let lost = AtomicUsize::new(0);
    Arc::new(move |src, _dst, raw| {
        let id = sniff::identity(raw);
        let ring = id.status.is_some_and(|s| (101..200).contains(&s));
        if src == callee && ring && lost.fetch_add(1, Ordering::SeqCst) < n {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    })
}

/// A held callee sends `100 Trying`, rings, and answers [`RING_FOR`] later;
/// the network loses every ring it sends and the loss model notes each one.
/// It rings again no sooner than T1 after its previous ring (RFC 3261 §17),
/// so it sends at most one ring per T1 of ringing, every copy lost, and the
/// call is answered and hung up.
#[tokio::test(start_paused = true)]
async fn a_callee_whose_every_ring_is_lost_rings_again_once_per_t1() {
    let bob_addr: SocketAddr = "127.0.0.1:5070".parse().unwrap();
    let h = Harness::with_transit_delay_and_send_fate(
        "actor-re-ring-paced",
        SIMULATED_TRANSIT_DELAY_MS,
        lose_the_rings_of(bob_addr),
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Corr", "t");
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::AllConfirmed(&["alice", "bob"]), GoalStep::Bye),
    ];
    let mut held = scripted_spec("bob", &bob, vec![]);
    held.disposition = Disposition::Held;
    held.goals = vec![
        Goal::new(Barrier::None, GoalStep::Ring { forks: &[], reliable: false }),
        Goal::new(Barrier::None, GoalStep::Answer { winner: None, loser_late_200: None })
            .after(RING_FOR),
    ];
    let call = ActorCall::new(
        vec![caller_spec("alice", &alice, ("bob", bob.clone()), goals), held],
        vec![],
        SettleBarrier::default_ceiling(),
        Expect::one(Branch::ANSWERED),
    );
    let ctx = CallCtx::new();
    h.note_losses(ctx.loss_notes(), &alice, &[&bob]);
    let verdict = run_built_actor_call(call, &env, &ctx).await;

    let rings = rings_sent(&h, &bob);
    let sent: Vec<u64> = rings.iter().map(|e| e.sent_ms).collect();
    assert!(rings.iter().all(|e| !e.delivered), "every ring was lost: {sent:?}");
    assert_eq!(sent, [100, 600, 1100, 1600, 2100], "the ring, then one copy per T1");
    assert_eq!(verdict.branch(), Some("answered"), "{verdict:?}");
    h.finish().await;
}

/// The 180s `callee` sent, in the order sent.
fn rings_sent(h: &Harness, callee: &Agent) -> Vec<RecordedSipEntry> {
    let ring = |e: &RecordedSipEntry| sniff::identity(&e.raw).status == Some(180);
    h.wire_entries().into_iter().filter(|e| e.from == callee.addr() && ring(e)).collect()
}

/// Fold each datagram lost to or from bob into `obs`, on his leg: a call
/// whose caller no actor plays.
fn fold_losses_on_bob(ctx: &CallCtx, obs: &ObservedState) {
    let obs = obs.clone();
    ctx.loss_notes().watch(move |message| {
        if message.leg.as_deref() == Some("bob") {
            let lost = Observation::Lost { leg: "bob", message: message.clone() };
            obs.record(lost, tokio::time::Instant::now());
        }
    });
}

/// When the caller of [`a_callee_ringing_a_resent_invite_rings_each_early_dialog_once_per_round`]
/// sends her INVITE again: between the callee's rounds of re-rings, so no copy
/// the INVITE draws shares an instant with one.
const RESENT_AT: [u64; 4] = [250, 750, 1250, 1750];

/// A callee that rings on the INVITE's arrival, sends no `100 Trying`, and
/// answers [`RING_FOR`] later; the caller sends her INVITE again at each of
/// [`RESENT_AT`], and each copy draws the callee's last provisional again
/// (RFC 3261 §17.2.1). The network loses every ring and every drawn copy.
/// Each round of re-rings sends one copy for the early dialog however many
/// copies of its ring were lost since the last round, T1 after the previous
/// round, and the call is answered and hung up.
#[tokio::test(start_paused = true)]
async fn a_callee_ringing_a_resent_invite_rings_each_early_dialog_once_per_round() {
    let bob_addr: SocketAddr = "127.0.0.1:5070".parse().unwrap();
    let h = Harness::with_transit_delay_and_send_fate(
        "actor-re-ring-resent-invite",
        SIMULATED_TRANSIT_DELAY_MS,
        lose_the_rings_of(bob_addr),
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let alice_task = {
        let (alice, bob) = (alice.clone(), bob.clone());
        tokio::spawn(async move {
            let start = tokio::time::Instant::now();
            let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).send().await;
            for at in RESENT_AT {
                tokio::time::sleep_until(start + Duration::from_millis(at)).await;
                call.retransmit().await;
            }
            call.expect(200).await;
            let mut dialog = call.ack().await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            dialog.bye().await.expect(200).await;
        })
    };
    let mut ringing = scripted_spec("bob", &bob, vec![]);
    ringing.disposition = Disposition::RingThenAnswer { ring: RING_FOR };
    let call = CallPlan {
        actors: vec![ringing],
        plan: vec![phase("established", |s| s.leg_at_least("bob", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let ctx = CallCtx::new();
    let obs = ObservedState::new();
    h.note_losses(ctx.loss_notes(), &alice, &[&bob]);
    fold_losses_on_bob(&ctx, &obs);
    let verdict = run_call_with(call, obs, &ctx, STEP_TIMEOUT, None).await;
    alice_task.await.expect("alice's side completes");

    let rings = rings_sent(&h, &bob);
    let sent: Vec<u64> = rings.iter().map(|e| e.sent_ms).collect();
    assert!(rings.iter().all(|e| !e.delivered), "every ring was lost: {sent:?}");
    assert_eq!(
        sent,
        [100, 350, 600, 850, 1100, 1350, 1600, 1850, 2100],
        "the ring and a round per T1, each INVITE copy drawing one more"
    );
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    h.finish().await;
}

/// A responder that answers any challenge with one static credential.
struct StaticCredential;

impl ChallengeResponder for StaticCredential {
    fn respond(&self, _: &Challenge, _: &str, _: &str) -> Option<String> {
        Some("Digest username=\"alice\", realm=\"sip\", nonce=\"n1\", response=\"0\"".to_string())
    }
}

/// The To-tags of the 180s `callee` sent on its INVITE of CSeq `cseq`.
fn ring_tags(h: &Harness, callee: &Agent, cseq: u32) -> Vec<String> {
    let tag = |e: &RecordedSipEntry| {
        let id = sniff::identity(&e.raw);
        (id.cseq == Some(cseq)).then(|| id.to_tag.unwrap_or_default().to_string())
    };
    rings_sent(h, callee).iter().filter_map(tag).collect()
}

/// A held callee rings the caller's INVITE, the network loses that ring, and
/// the callee challenges the INVITE `401` before its re-ring is due; the
/// caller sends the INVITE again with a credential, a new transaction of the
/// next CSeq (RFC 3261 §22.2). The callee rings and answers it: no ring on
/// the second INVITE carries the early dialog of the first.
#[tokio::test(start_paused = true)]
async fn a_ring_lost_on_a_challenged_invite_never_rings_its_retry() {
    let bob_addr: SocketAddr = "127.0.0.1:5070".parse().unwrap();
    let h = Harness::with_transit_delay_and_send_fate(
        "actor-re-ring-retried-invite",
        SIMULATED_TRANSIT_DELAY_MS,
        lose_rings_of(bob_addr, 1),
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let mut env = CallEnv::for_functional(&alice, &bob, None, bob.addr(), "X-Corr", "t");
    env.challenge_responder = Some(Arc::new(StaticCredential));
    let alice_confirmed = |s: &StateInner| s.leg_at_least("alice", LegPhase::Confirmed);
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None }),
        Goal::new(Barrier::pred("confirmed", alice_confirmed), GoalStep::Bye),
    ];
    let ring = || Goal::new(Barrier::None, GoalStep::Ring { forks: &[], reliable: false });
    let mut held = scripted_spec("bob", &bob, vec![]);
    held.disposition = Disposition::Held;
    held.goals = vec![
        ring(),
        Goal::new(Barrier::None, GoalStep::Final(HeldFinal { status: 401, winner: None }))
            .after(Duration::from_millis(200)),
        ring(),
        Goal::new(Barrier::None, GoalStep::Answer { winner: None, loser_late_200: None })
            .after(Duration::from_millis(1250)),
    ];
    let call = ActorCall::new(
        vec![caller_spec("alice", &alice, ("bob", bob.clone()), goals), held],
        vec![],
        SettleBarrier::default_ceiling(),
        Expect::one(Branch::ANSWERED),
    );
    let ctx = CallCtx::new();
    h.note_losses(ctx.loss_notes(), &alice, &[&bob]);
    let verdict = run_built_actor_call(call, &env, &ctx).await;

    let first = ring_tags(&h, &bob, C);
    assert_eq!(first.len(), 1, "the first INVITE rang once: {first:?}");
    let retry = ring_tags(&h, &bob, C + 1);
    assert!(!retry.is_empty(), "the retried INVITE rang");
    assert!(!retry.contains(&first[0]), "no ring of the retry under {first:?}: {retry:?}");
    assert_eq!(verdict.branch(), Some("answered"), "{verdict:?}");
    h.finish().await;
}
