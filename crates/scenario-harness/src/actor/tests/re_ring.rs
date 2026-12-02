//! A callee whose ringing provisional the loss model dropped rings again.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_message::sniff;
use sip_net_testkit::{Fate, SendFate};

use super::testkit::{caller_spec, scripted_spec};
use crate::actor::*;
use crate::realcall::{CallCtx, CallEnv, LostMessage};
use crate::{Harness, SIMULATED_TRANSIT_DELAY_MS};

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
    let notes = ctx.loss_notes();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        notes.note(LostMessage {
            leg: Some("bob".to_string()),
            inbound: false,
            method: None,
            status: Some(180),
            cseq_method: "INVITE".to_string(),
            sdp: false,
            call_id: String::new(),
            from_tag: String::new(),
            cseq: 1,
            reliable: false,
            to_tag: String::new(),
            arrived_before: vec![],
        });
    });
    let verdict = run_built_actor_call(call, &env, &ctx).await;
    assert_eq!(verdict.branch(), Some("abandoned"), "{verdict:?}");
    h.finish().await;
}

/// How long the held callee rings before it answers: off every multiple of
/// T1, so no re-ring falls on the answer's instant.
const RING_FOR: Duration = Duration::from_millis(2200);

/// More copies of the ring than a call ringing [`RING_FOR`] sends at one
/// copy per T1: the fabric loses this many, then delivers.
const LOST_RINGS: usize = 50;

/// The fabric loses the first [`LOST_RINGS`] provisionals above 100 that
/// `callee` sends, and delivers every other datagram.
fn lose_the_rings_of(callee: SocketAddr) -> SendFate {
    let lost = AtomicUsize::new(0);
    Arc::new(move |src, _dst, raw| {
        let id = sniff::identity(raw);
        let ring = id.status.is_some_and(|s| (101..200).contains(&s));
        if src == callee && ring && lost.fetch_add(1, Ordering::SeqCst) < LOST_RINGS {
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
        Goal::new(Barrier::None, GoalStep::Answer { winner: None }).after(RING_FOR),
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

    let rings: Vec<_> = h
        .wire_entries()
        .into_iter()
        .filter(|e| e.from == bob.addr() && sniff::identity(&e.raw).status == Some(180))
        .collect();
    let sent: Vec<u64> = rings.iter().map(|e| e.sent_ms).collect();
    assert!(rings.len() >= 2, "the callee rang again: {sent:?}");
    assert!(rings.iter().all(|e| !e.delivered), "every ring was lost: {sent:?}");
    let t1 = u64::try_from(T1.as_millis()).unwrap();
    assert!(sent.windows(2).all(|w| w[1] - w[0] >= t1), "rings T1 apart: {sent:?}");
    let per_t1 = usize::try_from(RING_FOR.as_millis() / T1.as_millis()).unwrap();
    assert!(rings.len() <= 1 + per_t1, "at most one ring per T1 of ringing: {sent:?}");
    assert_eq!(verdict.branch(), Some("answered"), "{verdict:?}");
    h.finish().await;
}
