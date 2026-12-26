//! **An answer kept for the caller's 200 across a takeover.** The stack
//! offers the callee `100rel` on its own behalf, the caller offers none, so
//! it acknowledges his reliable 183 itself and shows her an ordinary one,
//! which answers nothing (RFC 3262 §3, §5). The serving node dies after that
//! PRACK; the callee's 200, which need not repeat the answer (RFC 3261
//! §13.2.1), reaches the survivor. The answer rides the record, so the
//! survivor's 200 carries it.
//!
//! ```text
//!   alice ─INVITE(offer)─▶ primary ─INVITE(offer, 100rel)─▶ bob
//!   alice ◀─183(answer)─ primary ◀─183(answer, reliable)─ bob
//!                        primary ─PRACK─▶ bob               (replicated)
//!               ✗ primary killed, read dead ✗
//!   alice ◀─200(answer)─ SURVIVOR ◀─200─ bob
//! ```
//!
//! Beyond the failover sweep: a description one node received and another gives.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities};
use failover_harness::{worker_ordinals, FailoverHarness};
use sip_message::header::RSeq;

use crate::departure_support::bring_up_deciding;
use crate::inflight_resend::{
    assert_taken_over_once, kill_serving_node, reboot_and_reclaim, settle_to_one_cdr, split_mut,
    survivor_of, synchronized_call_ref, REPLICATE,
};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// Every call routes to bob, `Supported: 100rel` declared toward him.
fn offering_100rel_toward_bob() -> Arc<ScriptedDecisionEngine> {
    let decision = ScriptedDecisionEngine::builder().fallback(|_| {
        let mut route = route_to("127.0.0.1", 5070);
        route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
            toward_originator: None,
            toward_originated: Some(AdvertisedCapabilities {
                allow: None,
                supported: Some(vec!["100rel".to_string()]),
                accept: None,
            }),
            by_kind: Vec::new(),
        });
        NewCallResponse::Route(route)
    });
    Arc::new(decision.build())
}

#[tokio::test(start_paused = true)]
async fn the_survivors_200_carries_the_answer_the_dead_node_acknowledged() {
    let mut fh = FailoverHarness::new("reliable-answer-in-the-2xx-takeover", &["b1", "b2"]);
    let alice = fh.agent("alice", "127.0.0.1:5060").await;
    let bob = fh.agent("bob", "127.0.0.1:5070").await;
    let (proxy, mut w_b1, mut w_b2) =
        bring_up_deciding(&mut fh, offering_100rel_toward_bob()).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, _bak) = worker_ordinals(uas.request());
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    let shown = call.expect(183).await;
    assert!(shown.header::<RSeq>().is_none(), "she offered no 100rel");
    fh.advance(REPLICATE).await;
    let call_ref = synchronized_call_ref(&pri_ord, &w_b1, &w_b2).await;

    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let hydrated_before = kill_serving_node(&mut fh, primary, survivor, &pri_ord, &proxy).await;

    uas.respond(200, "OK").await;
    let answered = call.expect(200).await;
    assert_eq!(String::from_utf8_lossy(answered.body()), ANSWER, "the survivor's 200");
    assert_eq!(answered.to().tag(), shown.to().tag(), "in the dialog the dead node showed her");
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(200)).await;
    assert_taken_over_once(survivor_of(&pri_ord, &w_b1, &w_b2), hydrated_before);

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(60)).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}
