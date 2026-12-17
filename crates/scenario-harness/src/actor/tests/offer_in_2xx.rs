//! A callee that answered an offerless INVITE puts its offer in the 2xx and
//! holds it open until the ACK brings the answer (RFC 3264 §4): an UPDATE
//! offer overtaking that ACK is refused `491` (RFC 3311 §5.2).

use std::sync::Arc;
use std::time::Duration;

use sip_message::generators::InDialogMethod;

use crate::actor::*;
use crate::{Harness, ANSWER_SDP};

/// Alice's answer to bob's offer, then her next offer, one version up.
const ALICE_ANSWER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ALICE_REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";

#[tokio::test(start_paused = true)]
async fn an_update_offer_overtaking_the_ack_to_an_offering_2xx_is_refused_491() {
    overtaken_ack("actor-offer-in-2xx-update-491", |bob| {
        answering_spec(bob, Disposition::Answer, vec![])
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_scripted_offering_2xx_refuses_an_update_offer_overtaking_its_ack_491() {
    overtaken_ack("actor-scripted-offer-in-2xx-update-491", |bob| {
        let invite = GoalStep::ExpectRequest {
            kind: RequestKind::Initial,
            body: BodyExpect::Absent,
            matcher: None,
            rank: None,
        };
        let goals = vec![
            Goal::new(Barrier::None, invite),
            Goal::new(Barrier::None, GoalStep::Respond { status: 200 }),
        ];
        answering_spec(bob, Disposition::Scripted, goals)
    })
    .await;
}

/// Bob answering at once, as `disposition` with `goals`.
fn answering_spec(bob: &crate::Agent, disposition: Disposition, goals: Vec<Goal>) -> ActorSpec {
    ActorSpec {
        role: "bob",
        agent: bob.clone(),
        disposition,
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

/// Alice's offerless call to bob, her ACK with the answer held 300 ms while her
/// UPDATE offer goes at once: refused 491, retried after 1 s and answered.
async fn overtaken_ack(name: &str, bob_spec: impl FnOnce(&crate::Agent) -> ActorSpec) {
    let alice_addr: std::net::SocketAddr = "127.0.0.1:5060".parse().expect("an address");
    let held: sip_net_testkit::SendDelay = Arc::new(move |src, _dst, datagram| {
        (src == alice_addr && datagram.starts_with(b"ACK ")).then_some(Duration::from_millis(300))
    });
    let h = Harness::with_transit_delay_and_send_delay(name, 1, held).describe(
        "alice INVITEs with no offer; bob's 2xx offers; her ACK with the answer is held \
             in the network while her UPDATE offer overtakes it: bob refuses it 491, then \
             answers her retry once the ACK arrived",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let alice_task = {
        let alice = alice.clone();
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut call = alice.invite(&bob).send().await;
            call.expect(200).await;
            let mut dialog = call.ack_with(Some(ALICE_ANSWER)).await;
            let mut update = dialog.request(InDialogMethod::Update, Some(ALICE_REOFFER)).await;
            update.expect(491).await;
            tokio::time::sleep(Duration::from_millis(1000)).await;
            let mut retry = dialog.request(InDialogMethod::Update, Some(ALICE_REOFFER)).await;
            retry.expect(200).await;
            let mut bye = dialog.bye().await;
            bye.expect(200).await;
        })
    };

    let call = CallPlan {
        actors: vec![bob_spec(&bob)],
        plan: vec![phase("established", |s| s.leg_at_least("bob", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };

    let verdict = run_call(call, Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    alice_task.await.expect("alice's side completes");
    h.finish().await;
}
