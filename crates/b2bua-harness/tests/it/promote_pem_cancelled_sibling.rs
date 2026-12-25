//! An early-media promotion beside an earlier callee this stack CANCELled. B
//! rings past his ring deadline and is CANCELled, the failover's callee C
//! sends early media that is promoted to A's 200, and only then does B's
//! INVITE end: by his late 487 (RFC 3261 §9.2), or by the 64·T1 the stack
//! waits for it (§9.1). B's end is his own: A keeps her call, and C answers.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to_with_18x;
use b2bua::decision::{CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{hangup, settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::Harness;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
/// C's early-media answer, which his 200 repeats.
const EARLY: &str = "v=0\r\no=carol 1 1 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";

const RING: Duration = Duration::from_secs(5);
/// Past every hop of what a deadline sends.
const SETTLED: Duration = Duration::from_millis(100);
/// Past the wait for the final of a CANCELled INVITE (64·T1).
const PAST_THE_CANCEL_WAIT: Duration = Duration::from_secs(40);

/// B's INVITE ends, by his 487 where `he_answers_487`, once A holds the
/// promoted 200.
async fn a_cancelled_callee_ends_late(name: &str, he_answers_487: bool) {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let carol = h.agent_auto("carol").await;
    let (b, c) = (bob.addr(), carol.addr());
    let strategy = RelayFirst18xStrategy::PromotePemTo200;
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let mut r = route_to_with_18x(&b.ip().to_string(), b.port(), strategy);
            r.no_answer_ms = Some(RING.as_millis() as i64);
            r.callback_context = Some("ctx-failover".into());
            NewCallResponse::Route(r)
        })
        .on_failure(move |_req| {
            CallTreatment::Route(route_to_with_18x(&c.ip().to_string(), c.port(), strategy))
        })
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .tune(|c| c.keepalive_interval_sec = 3_600)
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas_b = bob.receive("INVITE").await;
    uas_b.respond(180, "Ringing").await;
    call.expect(180).await;
    h.advance(RING + SETTLED).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;

    let mut uas_c = carol.receive("INVITE").await;
    uas_c
        .respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;

    if he_answers_487 {
        uas_b.respond(487, "Request Terminated").await;
        bob.receive("ACK").await;
        h.advance(SETTLED).await;
    } else {
        h.advance(PAST_THE_CANCEL_WAIT).await;
    }
    let bye = alice.try_receive_tolerating("BYE", &[]).await;
    assert!(bye.is_none(), "the end of B's CANCELled INVITE ends no call of A's");

    uas_c.respond(200, "OK").with_sdp(EARLY).await;
    carol.receive("ACK").await;
    hangup(&mut dialog, &carol).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_late_487_of_a_cancelled_callee_leaves_the_promoted_call_up() {
    a_cancelled_callee_ends_late("promote-pem-sibling-late-487", true).await;
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_callee_who_never_answers_leaves_the_promoted_call_up() {
    a_cancelled_callee_ends_late("promote-pem-sibling-silent", false).await;
}
