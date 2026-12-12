//! The caller's PRACK answering a reliable provisional's offer to her
//! offerless INVITE completes that exchange on her dialog wherever it ends:
//! relayed to the callee, or answered by this stack where the callee's
//! dialog is gone (RFC 3262 §3). The final to her INVITE then states a
//! description she ignores (RFC 3261 §13.2.1); from a destination rerouted
//! to behind that provisional it carries none (RFC 6337 §3.1.1).
//!
//! ```text
//!   INVITE(no offer) → bob1: 183(100rel, offer) → alice
//!   bob1: 503 → reroute to bob2
//!   alice: PRACK(answer) → 200 from the B2BUA
//!   bob2: 200(INVITE, offer)                → alice: no description
//! ```

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallFailureResponse, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Harness, ServerTxn};
use sip_message::header::HeaderName;

fn body_of(txn: &ServerTxn) -> String {
    String::from_utf8_lossy(txn.request().body()).into_owned()
}

fn described(origin: &str, m: &str) -> String {
    let at = origin.rsplit(' ').next().unwrap_or_default();
    format!("v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 {at}\r\nt=0 0\r\n{m}")
}

/// bob1's reliable 183 offers his audio and reaches alice as written; bob1
/// then refuses the call 503 and the call reroutes to bob2. alice's PRACK
/// answering the 183 reaches the B2BUA after that refusal: it answers her
/// 200 itself, and she holds bob1's offer. bob2's 2xx offers his own
/// session under the early dialog's tag; bob2 never described the session
/// alice holds, and a second offer in a response to her INVITE is barred:
/// the 2xx carries no description.
#[tokio::test(start_paused = true)]
async fn a_final_after_a_reroute_behind_an_offer_pracked_after_the_refusal_carries_no_description()
{
    let h = Harness::new("sdp-later-offerless-prack-answered-here");
    let alice = h.agent("alice", "127.0.0.1:7760").await;
    let bob1 = h.agent("bob1", "127.0.0.1:7761").await;
    let bob2 = h.agent("bob2", "127.0.0.1:7762").await;
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(|_req| {
                let mut r = route_to("127.0.0.1", 7761);
                r.callback_context = Some("reroute-on-failure".into());
                NewCallResponse::Route(r)
            })
            .on_failure(|_req| CallFailureResponse::Route(route_to("127.0.0.1", 7762)))
            .build(),
    );
    let b2bua = B2buaSut::builder(decision).start(&h, "b2bua", "127.0.0.1:7763").await;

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

    let answer = described("alice 1 1 IN IP4 192.0.2.10", "m=audio 10000 RTP/AVP 0\r\n");
    let carried = Some(("application/sdp".to_string(), answer.into_bytes()));
    let (mut prack, _) = call.try_prack_carrying(&shown, carried).await.expect("a reliable 183");
    prack.expect(200).await;

    let mut uas2 = bob2.receive("INVITE").await;
    assert_eq!(body_of(&uas2), "", "the rerouted INVITE carries no offer");
    let bob2_offer = described("carol 9 1 IN IP4 192.0.2.30", "m=audio 30000 RTP/AVP 0\r\n");
    uas2.respond(200, "OK").with_sdp(&bob2_offer).await;
    let ok = call.expect(200).await;
    assert_eq!(ok.to().tag(), shown.to().tag(), "the 2xx confirms the early dialog");
    assert_eq!(String::from_utf8_lossy(ok.body()), "", "bob2 never described her session");
    assert_eq!(ok.raw(HeaderName::ContentType).next(), None, "no description: no Content-Type");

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
