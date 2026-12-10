//! The PRACKs of two forks (RFC 3262 §3): each early dialog numbers its
//! requests on its own (RFC 3261 §12.2.1.1), so both forks' first PRACKs carry
//! one CSeq, and each awaits its own 200.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};
use sip_net_testkit::Fate;

use crate::actor::*;
use crate::realcall::{CallCtx, InvitePlan};
use crate::{Agent, Harness, ANSWER_SDP, OFFER_SDP};

fn caller(alice: &Agent, bob: &Agent) -> ActorSpec {
    let plan = InvitePlan {
        via: bob.addr(),
        from: None,
        to: None,
        ruri: None,
        call_id: None,
        headers: vec![("Supported".to_string(), "100rel".to_string())],
        rewrite: Default::default(),
        presentation: Default::default(),
    };
    ActorSpec {
        role: "alice",
        agent: alice.clone(),
        disposition: Disposition::Caller,
        media: MediaState::offer(OFFER_SDP),
        goals: vec![Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: Some(plan) })],
        invite_targets: vec![("bob", bob.clone())],
        via: None,
        feed: CtxFeed::default(),
        cseq: None,
        delayed: vec![],
        answers: Default::default(),
        side_acts: Default::default(),
        claim: None,
    }
}

fn reliable(fork: &'static str) -> Goal {
    Goal::new(
        Barrier::None,
        GoalStep::Provisional(Provisional {
            fork: Some(fork),
            status: 183,
            sdp: true,
            reliable: true,
            prack_answer_after: Duration::ZERO,
        }),
    )
}

fn held(bob: &Agent, goals: Vec<Goal>) -> ActorSpec {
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

/// The `(CSeq, To tag)` of each PRACK 200 in `raws`, in order.
fn prack_200s<'a>(raws: impl Iterator<Item = &'a [u8]>) -> Vec<(u32, String)> {
    raws.filter_map(|raw| match CustomParser::new().parse(raw).ok()? {
        SipMessage::Response(r) if r.status() == 200 && r.cseq().method() == "PRACK" => {
            Some((r.cseq().seq(), r.to().tag().unwrap_or_default().to_string()))
        }
        _ => None,
    })
    .collect()
}

/// The fabric loses the first 200 to a PRACK on `fork`; every other datagram
/// arrives.
fn lose_first_prack_200_on(fork: &'static str) -> sip_net_testkit::SendFate {
    let lost = AtomicBool::new(false);
    Arc::new(move |_src, _dst, raw| {
        let on_fork = prack_200s(std::iter::once(raw)).iter().any(|(_, tag)| tag == fork);
        if on_fork && !lost.swap(true, Ordering::SeqCst) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    })
}

/// Two forks' reliable 183s, both PRACKed with one CSeq, then a 486: the
/// network loses f2's PRACK 200, and the call settles only once its
/// retransmission (RFC 3261 §17.1.2.2) reached alice. f1's 200, with the same
/// CSeq, answers f1's PRACK alone.
#[tokio::test(start_paused = true)]
async fn a_fork_s_prack_awaits_its_own_200_past_its_sibling_s() {
    let h = Harness::with_transit_delay_and_send_fate(
        "actor-fork-pracks-one-cseq",
        1,
        lose_first_prack_200_on("f2"),
    )
    .describe(
        "reliable 183(f1)+183(f2), each PRACKed with one CSeq; f2's PRACK 200 is lost; bob \
         rejects 486; the call settles once f2's PRACK has its 200",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let reject = Goal::new(Barrier::None, GoalStep::Final(HeldFinal { status: 486, winner: None }));
    let call = CallPlan {
        actors: vec![
            caller(&alice, &bob),
            held(&bob, vec![reliable("f1"), reliable("f2"), reject]),
        ],
        plan: vec![],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let (ctx, obs) = (CallCtx::new(), ObservedState::new());
    let accepted = ("alice", Expect::one(Branch::rejected(486)));
    let run = run_call_accepting(call, accepted, obs, &ctx, Duration::from_secs(5), None).await;
    assert!(run.is_ok(), "the rejected call settles, got {run:?}");

    let taken: Vec<Vec<u8>> = alice.wire_view().iter().map(|e| e.raw.to_vec()).collect();
    let answered = prack_200s(taken.iter().map(Vec::as_slice));
    let cseqs: Vec<u32> = answered.iter().map(|(cseq, _)| *cseq).collect();
    assert!(cseqs.windows(2).all(|w| w[0] == w[1]), "both PRACKs carry one CSeq: {answered:?}");
    for fork in ["f1", "f2"] {
        assert!(
            answered.iter().any(|(_, tag)| tag == fork),
            "alice took {fork}'s PRACK 200 before the call settled: {answered:?}"
        );
    }
    h.finish().await;
}
