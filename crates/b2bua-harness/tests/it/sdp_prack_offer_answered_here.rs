//! An offer the caller's PRACK carries after a reliable provisional answered
//! her INVITE's offer (RFC 3262 §5), answered by this stack where the
//! callee's dialog is gone, reaches no other leg: the version it spent is
//! accounted, and her next offer reaches a destination rerouted to as the
//! next version of the session that destination holds (RFC 3264 §8).
//!
//! ```text
//!   INVITE(offer v1) → bob1: 183(100rel, answer) → alice
//!   bob1: 503 → reroute to bob2 (INVITE, v1)
//!   alice: PRACK(offer v2) → 200 from the B2BUA
//!   bob2: 200(INVITE, answer); ACK
//!   alice: UPDATE(offer v3)                 → bob2: version 2
//! ```
//!
//! The 2xx from bob2 restates a session alice ignores: the
//! `second-answer-repeats-the-first` rule it breaks is waived on the B2BUA
//! alone, an open defect this test does not state.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallFailureResponse, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Harness, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;

fn body_of(txn: &ServerTxn) -> String {
    String::from_utf8_lossy(txn.request().body()).into_owned()
}

fn described(origin: &str, m: &str) -> String {
    let at = origin.rsplit(' ').next().unwrap_or_default();
    format!("v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 {at}\r\nt=0 0\r\n{m}")
}

fn alice(version: u64, port: u16) -> String {
    described(
        &format!("alice 1 {version} IN IP4 192.0.2.10"),
        &format!("m=audio {port} RTP/AVP 0\r\n"),
    )
}

/// bob1's reliable 183 answers alice's offer, then bob1 refuses the call 503
/// and the call reroutes to bob2 with alice's first version. alice's PRACK
/// offers a second version, which the B2BUA answers itself: bob2 never
/// receives it. Her UPDATE offering a third version reaches bob2 as the
/// version after the one he holds.
#[tokio::test(start_paused = true)]
async fn a_prack_offer_answered_here_spends_a_version_no_other_leg_receives() {
    let h = Harness::new("sdp-prack-offer-answered-here");
    h.waive(
        WaiverScope::rule(
            "second-answer-repeats-the-first",
            "open defect: after a reroute behind a reliable answer, the B2BUA never \
             re-describes the new destination's session to the caller",
        )
        .on_party("b2bua"),
    );
    let alice_ua = h.agent("alice", "127.0.0.1:7768").await;
    let bob1 = h.agent("bob1", "127.0.0.1:7769").await;
    let bob2 = h.agent("bob2", "127.0.0.1:7770").await;
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(|_req| {
                let mut r = route_to("127.0.0.1", 7769);
                r.callback_context = Some("reroute-on-failure".into());
                NewCallResponse::Route(r)
            })
            .on_failure(|_req| CallFailureResponse::Route(route_to("127.0.0.1", 7770)))
            .build(),
    );
    let b2bua = B2buaSut::builder(decision).start(&h, "b2bua", "127.0.0.1:7771").await;

    let mut call = alice_ua
        .invite(&bob1)
        .with_header("Supported", "100rel")
        .with_sdp(&alice(1, 10000))
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas1 = bob1.receive("INVITE").await;
    let answer = described("bob 7 1 IN IP4 192.0.2.20", "m=audio 20000 RTP/AVP 0\r\n");
    uas1.respond(183, "Session Progress").reliable(1).with_sdp(&answer).await;
    let shown = call.expect(183).await;
    assert_eq!(shown.sdp(), Some(answer.as_bytes()), "bob1's reliable answer as written");
    uas1.respond(503, "Service Unavailable").await;
    bob1.receive("ACK").await;

    let carried = Some(("application/sdp".to_string(), alice(2, 10002).into_bytes()));
    let (mut prack, _) = call.try_prack_carrying(&shown, carried).await.expect("a reliable 183");
    prack.expect(200).await;
    let mut uas2 = bob2.receive("INVITE").await;
    assert!(body_of(&uas2).contains("o=alice 1 1 "), "bob2 is offered alice's first version");
    let bob2_answer = described("carol 9 1 IN IP4 192.0.2.30", "m=audio 30000 RTP/AVP 0\r\n");
    uas2.respond(200, "OK").with_sdp(&bob2_answer).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob2.receive("ACK").await;

    let mut update =
        dialog.send_request(InDialogMethod::Update).with_sdp(&alice(3, 10004)).send().await;
    let mut at_bob2 = bob2.receive("UPDATE").await;
    assert!(
        body_of(&at_bob2).contains("o=alice 1 2 "),
        "bob2 holds alice's first version: her next offer reaches him as the second, got {}",
        body_of(&at_bob2),
    );
    let bob2_moved = described("carol 9 2 IN IP4 192.0.2.30", "m=audio 30002 RTP/AVP 0\r\n");
    at_bob2.respond(200, "OK").with_sdp(&bob2_moved).await;
    update.expect(200).await;

    let mut bye = dialog.bye().await;
    bob2.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    assert_eq!(b2bua.cdr_records().len(), 1, "one call record");
    let _report = h.finish().await;
}
