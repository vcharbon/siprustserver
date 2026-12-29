//! **A promoted call's callee is still unanswered when its worker is lost.** His
//! 183 stating `P-Early-Media` was promoted to a 200 toward the caller, so no
//! setup deadline is left and his INVITE's bound alone ends the call: it runs
//! from the INVITE's first copy, on whichever run of the worker it ends
//! (ADR-0044 §4). He is CANCELled (RFC 3261 §9.1) and she is BYEd.
//!
//! Beyond the failover sweep: a promoted call given up at its callee's bound.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to_with_18x;
use b2bua::decision::{CallDecisionEngine, NewCallResponse, ScriptedDecisionEngine};
use call::features::RelayFirst18xStrategy;
use failover_harness::FailoverHarness;
use sip_message::Method;

use crate::departure_support::{
    bring_up_deciding, first_sent_at, only_probed, placed, restart_in_place, LEFT_AT_LEAST,
};
use crate::inflight_resend::{settle_to_one_cdr, split_mut};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// The INVITE bound the workers run under, in ms.
const BOUND_MS: u64 = b2bua::B2buaConfig::DEFAULT_INVITE_TXN_TIMEOUT_SEC as u64 * 1_000;

fn promoting() -> Arc<dyn CallDecisionEngine> {
    let route = || route_to_with_18x("127.0.0.1", 5070, RelayFirst18xStrategy::PromotePemTo200);
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(route()))
            .build(),
    )
}

/// Run the clock to `at_ms`.
async fn until(fh: &FailoverHarness, at_ms: u64) {
    fh.advance(Duration::from_millis(at_ms.saturating_sub(fh.now_ms() as u64))).await;
}

/// The worker dies `lost_ms` past bob's INVITE and is back after `away`: the
/// call ends at the INVITE's bound, or [`LEFT_AT_LEAST`] past the return where
/// that is later.
async fn ends_at_the_bound(name: &str, lost_ms: u64, away: Duration) {
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", "127.0.0.1:5060").await;
    let bob = fh.agent("bob", "127.0.0.1:5070").await;
    let (proxy, mut w_b1, mut w_b2) = bring_up_deciding(&mut fh, promoting()).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut at_bob = bob.receive("INVITE").await;
    let early = at_bob.respond(183, "Session Progress");
    early.with_header("P-Early-Media", "sendrecv").with_sdp(EARLY).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;

    let dialled =
        first_sent_at(&fh, bob.addr(), &Method::Invite, |_| true).expect("bob was dialled");
    until(&fh, dialled + lost_ms).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    restart_in_place(&mut fh, primary, survivor, &pri_ord, &proxy, &bob, away).await;
    let left_at_least = (away + LEFT_AT_LEAST).as_millis() as u64;
    let ends = (dialled + BOUND_MS).max(dialled + lost_ms + left_at_least);
    while (fh.now_ms() as u64) + 1_000 < ends {
        fh.advance(Duration::from_secs(1)).await;
        only_probed(&alice).await;
        only_probed(&bob).await;
    }
    until(&fh, ends + 800).await;

    let cancelled = first_sent_at(&fh, bob.addr(), &Method::Cancel, |_| true)
        .expect("bob is CANCELled by the bound");
    assert!((ends..ends + 800).contains(&cancelled), "{} ms late", cancelled - ends);
    bob.receive("CANCEL").await.respond(200, "OK").await;
    at_bob.respond(487, "Request Terminated").await;
    bob.receive("ACK").await;
    alice.receive("BYE").await.respond(200, "OK").await;

    fh.advance(Duration::from_secs(70)).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
async fn a_restart_leaves_a_promoted_callee_the_bound_his_invite_started() {
    ends_at_the_bound("promoted-bound-restart", 60_000, Duration::ZERO).await;
}

#[tokio::test(start_paused = true)]
async fn a_promoted_callee_whose_bound_ended_with_no_worker_is_cancelled_soon_after_its_return() {
    ends_at_the_bound("promoted-bound-past", BOUND_MS - 10_000, Duration::from_secs(20)).await;
}
