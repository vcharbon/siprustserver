//! A release reroute whose replacement callee C sends nothing at all. The
//! caller A and the displaced callee B are in a call at its maximum duration,
//! the reroute dials C and C's INVITE meets its first-response deadline. The
//! reroute fails as it does when C rings unanswered: A and B are BYEd, and the
//! setup's failure consult, meant for a caller with no answer, is never made.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallReleaseResponse, CallTreatment, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::ReleaseEventKind;
use scenario_harness::Harness;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(60);
/// When the stack gives up on an INVITE that draws no response at all.
const FIRST_RESPONSE: Duration = Duration::from_secs(5);
/// Past every hop of what a deadline sends, short of its first repeat at T1.
const SETTLED: Duration = Duration::from_millis(100);

#[tokio::test(start_paused = true)]
async fn a_silent_replacement_fails_the_reroute_with_no_setup_consult() {
    let h = Harness::with_transit_delay("reroute-replacement-silent", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let carol = h.agent_auto("carol").await;
    let consults = Arc::new(AtomicUsize::new(0));
    let (b, c, consulted) = (bob.addr(), carol.addr(), consults.clone());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let mut r = route_to(&b.ip().to_string(), b.port());
            r.features.platform.max_duration_ms = CAP.as_millis() as i64;
            r.callback_context = Some("ctx-release".into());
            r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(r)
        })
        .on_release(move |_req| {
            let to_c = route_to(&c.ip().to_string(), c.port());
            ReleaseOutcome::Respond(CallReleaseResponse::Route(to_c))
        })
        .on_failure(move |_req| {
            consulted.fetch_add(1, Ordering::SeqCst);
            CallTreatment::Relay { label: None }
        })
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
        })
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(CAP).await;
    carol.receive("INVITE").await;
    h.advance(FIRST_RESPONSE + SETTLED).await;
    carol.drain().await;
    assert_eq!(consults.load(Ordering::SeqCst), 0, "no setup consult on an answered call");
    alice.receive("BYE").await.respond(200, "OK").await;
    bob.receive("BYE").await.respond(200, "OK").await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let records = b2bua.cdr_records();
    let failed = |reason: &Option<String>| reason.as_deref() == Some("release-reroute-failed");
    assert!(
        records.iter().flat_map(|r| &r.events).any(|e| failed(&e.reason)),
        "the CDR states the reroute failed: {records:?}"
    );
    let _ = h.finish().await;
}
