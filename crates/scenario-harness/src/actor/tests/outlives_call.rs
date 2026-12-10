//! The UA outlives the call (RFC 3261 §12.2.2, §17.1.2.2): an actor whose leg
//! ended keeps answering what still reaches it until the call's verdict drops
//! it, so a request re-sent on the early dialog its final ended draws a 481.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_message::generators::InDialogMethod;
use sip_net_testkit::{Fate, SendFate};

use crate::actor::*;
use crate::agent::Inbound;
use crate::realcall::{CallCtx, CallScope};
use crate::{Harness, StepError, ANSWER_SDP, OFFER_SDP};

/// Alice's INFO on bob's early dialog is lost on its way; she cancels, bob
/// answers 487 and she ACKs it, so bob's leg ends. Her INFO's re-send
/// (Timer E) then reaches bob, whose actor still reads and answers it 481.
#[tokio::test(start_paused = true)]
async fn a_request_re_sent_after_the_callees_leg_ended_draws_its_481() {
    let infos = Arc::new(AtomicUsize::new(0));
    let fate: SendFate = {
        let infos = infos.clone();
        Arc::new(move |_src, _dst, wire: &[u8]| {
            let first = wire.starts_with(b"INFO ") && infos.fetch_add(1, Ordering::SeqCst) == 0;
            if first {
                Fate::Lose
            } else {
                Fate::Deliver
            }
        })
    };
    let h = Harness::with_transit_delay_and_send_fate("actor-outlives-call", 1, fate).describe(
        "RFC 3261 §12.2.2, §17.1.2.2: alice's INFO on the early dialog is lost, \
         she cancels; its re-send after bob's 487 draws bob's 481",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let ctx = CallCtx::new();
    let obs = ObservedState::new();
    let bob_actor = ActorState::from_spec(
        ActorSpec {
            role: "bob",
            agent: bob.clone(),
            disposition: Disposition::RingThenSilent,
            media: MediaState::answer(ANSWER_SDP),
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
        obs.clone(),
        Arc::new(CallScope::new()),
        &ctx,
        STEP_TIMEOUT,
        None,
        Automatics::default(),
        None,
        None,
    );

    let caller = Box::pin(async {
        let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).send().await;
        call.try_expect(180).await?;
        call.send_request(InDialogMethod::Info).try_send().await?;
        call.cancel().await.try_expect(200).await?;
        call.try_expect(487).await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            obs.with_snapshot(|s| s.leg("bob").phase() == LegPhase::Terminated),
            "bob's leg ended with its 487"
        );
        let due = alice.next_due().expect("the lost INFO is due again");
        tokio::time::sleep_until(due).await;
        alice.send_due().await;
        loop {
            match alice.recv_any().await {
                Ok(Inbound::Response(r)) if r.cseq().method().as_str() == "INFO" => {
                    return Ok::<_, StepError>(r.status());
                }
                Ok(_) | Err(StepError::Timeout { .. }) => {}
                Err(e) => return Err(e),
            }
        }
    });

    let status = tokio::select! {
        r = caller => r.expect("the caller's side of the call"),
        f = Box::pin(run_actor(Box::new(bob_actor))) => panic!("bob's actor ended with the call: {f:?}"),
    };
    assert_eq!(status, 481);
    h.finish().await;
}
