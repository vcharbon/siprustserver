//! The copies of its caller's initial INVITE that meet an undecided call
//! parked behind a closed gate (ADR-0055 §8), at the edges of its wait: the
//! gate opens as the copy arrives, the call is gone by the copy's turn, the
//! INVITE is older than an owner may still ask a decision for, or the copy is
//! a merged request under a branch of its own. The caller is answered once,
//! and no copy is admitted as a new call (ADR-0022).

use std::sync::atomic::Ordering;
use std::time::Duration;

use super::deferred_copy_tests::{ack_of, Scene, CID};
use crate::router::test_support::invite;

/// The fabric's transit, at whose end the copy is at the node's socket.
const TRANSIT: Duration = Duration::from_millis(1);
/// More runtime steps than a copy takes from the socket to the end of its
/// turn.
const STEPS: usize = 8;
/// Past the start bound (4 s) and the setup budget (5 s), both counted from
/// the INVITE's receipt.
const PAST_THE_SETUP: Duration = Duration::from_secs(6);

/// The gate opens as the copy goes through the node, at each step of the
/// runtime on its way: in the transaction layer, queued for its turn, or
/// judged. Whichever of the copy and the arming comes first, the call's
/// rebuilt transaction answers the caller.
#[tokio::test(start_paused = true)]
async fn a_copy_arriving_as_the_gate_opens_is_answered_by_the_armed_call() {
    for steps in 0..STEPS {
        let s = Scene::parked().await;
        s.send_now(invite("w0", "w1", CID).image()).await;
        tokio::time::sleep(TRANSIT).await;
        for _ in 0..steps {
            tokio::task::yield_now().await;
        }
        s.open();
        s.answered_once("SIP/2.0 486").await;
        assert_eq!(s.asked.load(Ordering::SeqCst), 1, "asked again once, {steps} steps in");
        s.no_new_call(1).await;
    }
}

/// The parked call ends under a turn ahead of the copy's: the copy draws the
/// bare 503 of a caller never answered.
#[tokio::test(start_paused = true)]
async fn a_copy_whose_parked_call_is_gone_at_its_turn_is_refused_unavailable() {
    let s = Scene::parked().await;
    let state = &s.n.core.router_ctx().state;
    let ahead = state.lock(&s.call.call_ref).await;
    s.retransmit().await;
    s.record_gone().await;
    state.remove(&s.call.call_ref);
    drop(ahead);

    s.answered_once("SIP/2.0 503 Service Unavailable").await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    s.no_new_call(0).await;
}

/// The gate stays closed past the time the caller's INVITE leaves to ask a
/// decision: her copy draws nothing from the parked call, and the gate that
/// then opens draws the bare 503, once, no decision asked.
#[tokio::test(start_paused = true)]
async fn a_copy_past_the_setup_budget_of_a_parked_call_waits_for_the_armed_calls_refusal() {
    let s = Scene::parked().await;
    tokio::time::sleep(PAST_THE_SETUP).await;
    s.retransmit().await;
    let early = s.finals().await;
    assert!(early.is_empty(), "nothing answers the copy while parked: {early:?}");
    s.open();
    s.answered_once("SIP/2.0 503 Service Unavailable").await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    s.no_new_call(1).await;
}

/// A copy under another branch is a request merged with the INVITE (RFC 3261
/// §8.2.2.2), answered 482 at once by the parked call, which then answers the
/// INVITE itself. A guard of the merge the parked call keeps answering.
#[tokio::test(start_paused = true)]
async fn a_copy_under_another_branch_is_answered_merged_by_the_parked_call() {
    let s = Scene::parked().await;
    let own = format!("branch=z9hG4bK-{CID}");
    let other = "branch=z9hG4bK-another-path";
    let rebranched = |raw: &[u8]| String::from_utf8_lossy(raw).replace(&own, other).into_bytes();
    s.send(&rebranched(invite("w0", "w1", CID).image())).await;
    let merged = s.finals().await;
    assert!(!merged.is_empty(), "the merged request is answered");
    assert!(merged.iter().all(|f| f.starts_with("SIP/2.0 482")), "482: {merged:?}");
    s.send(&rebranched(&ack_of(&merged[0]))).await;

    s.open();
    s.answered_once("SIP/2.0 486").await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 1, "the decision asked again once");
    s.no_new_call(1).await;
}
