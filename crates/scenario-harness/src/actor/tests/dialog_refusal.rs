//! The reactive actor answers what its UA's dialog table refuses on its own
//! (RFC 3261 §12.2.2), and the verdict still fails the run unless opted in.

use std::time::Duration;

use sip_message::generators::InDialogMethod;

use crate::actor::*;
use crate::dialogs::DIALOG_UNKNOWN;
use crate::{Harness, WaiverScope, ANSWER_SDP, OFFER_SDP};

/// bob, an actor that answers at once and stays up until the caller's BYE.
fn answering_bob(bob: &crate::Agent) -> CallPlan {
    bob_until(bob, Disposition::Answer, MediaState::answer(ANSWER_SDP), LegPhase::Confirmed)
}

/// bob, an actor of `disposition`, in a plan whose one phase waits for his
/// leg to reach `until`.
fn bob_until(
    bob: &crate::Agent,
    disposition: Disposition,
    media: MediaState,
    until: LegPhase,
) -> CallPlan {
    CallPlan {
        actors: vec![ActorSpec {
            role: "bob",
            agent: bob.clone(),
            disposition,
            media,
            goals: vec![],
            invite_targets: vec![],
            via: None,
            feed: CtxFeed::default(),
            cseq: None,
            delayed: vec![],
            answers: Default::default(),
            side_acts: Default::default(),
            claim: None,
        }],
        plan: vec![phase("bob's leg reached", move |s| s.leg_at_least("bob", until))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
    }
}

/// alice calls the actor bob, sends an OPTIONS under a To-tag bob never
/// minted, and expects bob's own 481; then she hangs up. The forged request
/// spends nothing of her dialog's CSeq space (§12.2.1.1); the audit's two
/// charges to alice for it are waived, being the stimulus.
async fn forged_options_drawn_481(h: &Harness) {
    for rule in ["mid-dialog-tags", "no-to-tag-on-initial-request"] {
        h.waive(WaiverScope::rule(rule, "alice forges the To-tag on purpose").on_party("alice"));
    }
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let alice_task = {
        let (alice, bob) = (alice.clone(), bob.clone());
        tokio::spawn(async move {
            let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).send().await;
            call.expect(200).await;
            let mut dialog = call.ack().await;
            let before = dialog.local_cseq();
            let mut forged =
                dialog.send_request(InDialogMethod::Options).with_to_tag("bob-forged").send().await;
            dialog.set_local_cseq(before);
            forged.expect(481).await;
            let mut bye = dialog.bye().await;
            bye.expect(200).await;
        })
    };
    let verdict = run_call(answering_bob(&bob), Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the call itself completes, got {verdict:?}");
    alice_task.await.unwrap();
}

/// Opted in, the run passes: the 481 came from the actor itself.
#[tokio::test(start_paused = true)]
async fn the_actor_refuses_a_request_on_no_dialog_with_481() {
    let h = Harness::new("actor-dialog-481")
        .describe("the actor bob answers 481 to an OPTIONS under a To-tag he never minted");
    h.waive(
        WaiverScope::rule(DIALOG_UNKNOWN, "alice forges the To-tag on purpose").on_party("bob"),
    );
    forged_options_drawn_481(&h).await;
    h.finish().await;
}

/// RFC 3261 §12.3: alice CANCELs bob's ringing call, then sends him an INFO
/// on the early dialog before his 487 reaches her. bob's actor answers it
/// 481 on its own, and the run passes: the INFO crossed his final.
#[tokio::test(start_paused = true)]
async fn the_actor_refuses_a_request_crossing_its_final_with_481_and_passes() {
    let h = Harness::new("actor-dialog-crossing-final").describe(
        "alice CANCELs bob's ring and sends an early INFO before his 487 reaches her: \
         bob answers it 481 and no dialog verdict fails the run",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let alice_task = {
        let (alice, bob) = (alice.clone(), bob.clone());
        tokio::spawn(async move {
            let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).send().await;
            call.expect(180).await;
            let mut cancel = call.cancel().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
            let mut info = call.send_request(InDialogMethod::Info).send().await;
            info.expect(481).await;
            cancel.expect(200).await;
            call.expect(487).await;
        })
    };
    let silent =
        bob_until(&bob, Disposition::RingThenSilent, MediaState::none(), LegPhase::Terminated);
    let verdict = run_call(silent, Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the refused call completes, got {verdict:?}");
    alice_task.await.unwrap();
    h.finish().await;
}

/// Not opted in, the verdict fails the run at `finish`, naming the UA, the
/// request and the tag it holds.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "bob: OPTIONS To-tag bob-forged names no dialog (holds bob-tag-")]
async fn the_actors_verdict_fails_the_run_unless_opted_in() {
    let h = Harness::new("actor-dialog-gate");
    forged_options_drawn_481(&h).await;
    h.finish().await;
}

/// A request the dialog table refuses for its CSeq still arrived: it closes the
/// CSeq hole it would otherwise leave in the receiver's ledger, so a late
/// retransmission refused after a later request settles the call.
#[tokio::test(start_paused = true)]
async fn a_request_refused_for_its_cseq_fills_the_ledger_s_gap() {
    use crate::dialogs::{DIALOG_CSEQ_BACKWARDS, DIALOG_CSEQ_SKIP};
    let h = Harness::new("actor-dialog-late-cseq").describe(
        "alice's in-dialog INFO with the higher CSeq reaches bob first, the lower one after \
         it: bob refuses the late one 500, and his ledger holds no CSeq hole",
    );
    h.waive(WaiverScope::rule(DIALOG_CSEQ_SKIP, "the reordering is the stimulus").on_party("bob"));
    h.waive(
        WaiverScope::rule(DIALOG_CSEQ_BACKWARDS, "the reordering is the stimulus").on_party("bob"),
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let alice_task = {
        let (alice, bob) = (alice.clone(), bob.clone());
        tokio::spawn(async move {
            let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).send().await;
            call.expect(200).await;
            let mut dialog = call.ack().await;
            let before = dialog.local_cseq();
            dialog.set_local_cseq(before + 1);
            let mut later = dialog.send_request(InDialogMethod::Info).send().await;
            later.expect(200).await;
            dialog.set_local_cseq(before);
            let mut late = dialog.send_request(InDialogMethod::Info).send().await;
            late.expect(500).await;
            dialog.set_local_cseq(before + 2);
            let mut bye = dialog.bye().await;
            bye.expect(200).await;
        })
    };
    let verdict = run_call(answering_bob(&bob), Duration::from_secs(5)).await;
    assert!(verdict.is_ok(), "the late request leaves no CSeq hole, got {verdict:?}");
    alice_task.await.unwrap();
    h.finish().await;
}
