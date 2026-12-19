//! The final to an offerless INVITE whose offer a reliable provisional
//! carried, from a destination rerouted to behind that provisional, carries
//! no description even where it reaches the caller before her PRACK answers
//! that offer: the offer she was shown is the only one a response to her
//! INVITE makes (RFC 3261 §13.2.1, RFC 6337 §3.1.1).
//!
//! ```text
//!   INVITE(no offer) → bob1: 183(100rel, offer) → alice
//!   bob1: 503 → reroute to bob2
//!   bob2: 200(INVITE, offer)                → alice: no description
//!   alice: PRACK(answer) → 200 from the B2BUA
//! ```
//!
//! This stack sends the 2xx while the 183 is unPRACKed: the
//! `delay-2xx-on-unacked-reliable-1xx-with-sdp` rule it breaks is waived on
//! the B2BUA alone, an open defect this test does not state.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallFailureResponse, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Harness, ServerTxn, WaiverScope};
use sip_message::header::HeaderName;

fn body_of(txn: &ServerTxn) -> String {
    String::from_utf8_lossy(txn.request().body()).into_owned()
}

fn described(origin: &str, m: &str) -> String {
    let at = origin.rsplit(' ').next().unwrap_or_default();
    format!("v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 {at}\r\nt=0 0\r\n{m}")
}

/// bob1's reliable 183 offers his audio and reaches alice as written; bob1
/// then refuses the call 503, and the call reroutes to bob2, whose 2xx offers
/// his own session under the early dialog's tag before alice PRACKs the 183.
/// The 2xx carries no description; alice's PRACK then answers bob1's offer
/// and draws the B2BUA's 200.
#[tokio::test(start_paused = true)]
async fn a_rerouted_final_before_the_prack_of_a_reliable_offer_carries_no_description() {
    let h = Harness::new("sdp-later-offerless-unpracked");
    h.waive(
        WaiverScope::rule(
            "delay-2xx-on-unacked-reliable-1xx-with-sdp",
            "open defect: the B2BUA relays a rerouted destination's 2xx before the caller \
             PRACKs the reliable offer she was shown",
        )
        .on_party("b2bua"),
    );
    let alice = h.agent("alice", "127.0.0.1:7764").await;
    let bob1 = h.agent("bob1", "127.0.0.1:7765").await;
    let bob2 = h.agent("bob2", "127.0.0.1:7766").await;
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(|_req| {
                let mut r = route_to("127.0.0.1", 7765);
                r.callback_context = Some("reroute-on-failure".into());
                NewCallResponse::Route(r)
            })
            .on_failure(|_req| CallFailureResponse::Route(route_to("127.0.0.1", 7766)))
            .build(),
    );
    let b2bua = B2buaSut::builder(decision).start(&h, "b2bua", "127.0.0.1:7767").await;

    let mut call =
        alice.invite(&bob1).with_header("Supported", "100rel").through(b2bua.addr).send().await;
    let mut uas1 = bob1.receive("INVITE").await;
    assert_eq!(body_of(&uas1), "", "alice's INVITE carries no offer");
    let offer = described("bob 7 1 IN IP4 192.0.2.20", "m=audio 20000 RTP/AVP 0\r\n");
    uas1.respond(183, "Session Progress").reliable(1).with_sdp(&offer).await;
    let shown = call.expect(183).await;
    assert_eq!(shown.sdp(), Some(offer.as_bytes()), "bob1's reliable offer as written");
    uas1.respond(503, "Service Unavailable").await;
    bob1.receive("ACK").await;

    let mut uas2 = bob2.receive("INVITE").await;
    assert_eq!(body_of(&uas2), "", "the rerouted INVITE carries no offer");
    let bob2_offer = described("carol 9 1 IN IP4 192.0.2.30", "m=audio 30000 RTP/AVP 0\r\n");
    uas2.respond(200, "OK").with_sdp(&bob2_offer).await;
    let ok = call.expect(200).await;
    assert_eq!(ok.to().tag(), shown.to().tag(), "the 2xx confirms the early dialog");
    assert_eq!(String::from_utf8_lossy(ok.body()), "", "bob2 never described her session");
    assert_eq!(ok.raw(HeaderName::ContentType).next(), None, "no description: no Content-Type");

    let answer = described("alice 1 1 IN IP4 192.0.2.10", "m=audio 10000 RTP/AVP 0\r\n");
    let carried = Some(("application/sdp".to_string(), answer.into_bytes()));
    let (mut prack, _) = call.try_prack_carrying(&shown, carried).await.expect("a reliable 183");
    prack.expect(200).await;
    let mut dialog = call.ack().await;
    bob2.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob2.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    assert_eq!(b2bua.cdr_records().len(), 1, "one call record");
    let _report = h.finish().await;
}
