//! **RFC 3261 §12.3 — a request relayed to the caller leaves ahead of the 487
//! to her INVITE.** The callee's request on the early dialog crosses the
//! caller's CANCEL while its turn is still sending the relay: the relay rides
//! the early dialog before the 487 ends it, and the callee's request draws its
//! final (§9.2).

use std::sync::Arc;
use std::time::Duration;

use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Harness, Party};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use crate::slow_send::{NextSendIsSlow, SLOW_SEND};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=sendrecv\r\n";
const BOB_REOFFER: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=sendonly\r\n";
const ALICE_REANSWER: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=recvonly\r\n";

/// Bob answers alice's offer in a reliable 183 she PRACKs, then sends `method`
/// (its body `offer`) on that early dialog, whose relay is held at its send
/// while her CANCEL arrives.
async fn a_request_crossed_by_the_cancel(name: &str, method: InDialogMethod, offer: Option<&str>) {
    let label = method.as_str();
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let at = h.next_addr().to_string();
    let slow = Arc::new(NextSendIsSlow::default());
    let b2bua = B2buaSut::route_all_to("127.0.0.1", bob.addr().port())
        .turn_probe(TurnProbes::new(slow.clone()))
        .start(&h, "b2bua", &at)
        .await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    let progress = call.expect(183).await;
    let a_tag = progress.to().tag().expect("the caller's early dialog").to_string();
    let rseq = progress.raw(HeaderName::RSeq).next().expect("a reliable 183").trim().to_string();
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&a_tag)
        .with_rack(&format!("{rseq} {} INVITE", Party::Caller.first_cseq()))
        .send()
        .await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    let before = h.wire_entries().len();

    slow.arm();
    let mut early = uas.dialog();
    let mut from_bob = early.request(method, offer).await;
    h.advance(Duration::from_millis(2)).await;
    assert!(slow.holds_a_send(), "the turn of bob's {label} is held at its relay");
    let mut cxl = call.cancel().await;
    h.advance(SLOW_SEND * 2).await;

    let to_alice: Vec<String> = h.wire_entries()[before..]
        .iter()
        .filter(|e| e.from == b2bua.addr && e.to == alice.addr())
        .map(|e| {
            let text = String::from_utf8_lossy(&e.raw).into_owned();
            text.split(' ').find(|w| !w.starts_with("SIP/2.0")).unwrap_or_default().to_string()
        })
        .collect();
    assert_eq!(
        to_alice,
        [label, "200", "487"],
        "nothing follows the 487 of her INVITE: the relayed {label} leaves ahead of it"
    );

    let mut at_alice = alice.receive(label).await;
    match offer {
        Some(_) => at_alice.respond(200, "OK").with_sdp(ALICE_REANSWER).await,
        None => at_alice.respond(200, "OK").await,
    };
    cxl.expect(200).await;
    call.expect(487).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    from_bob.expect(487).await;
    uas.respond(487, "Request Terminated").await;
    bob.receive("ACK").await;

    h.advance(Duration::from_secs(1)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _report = h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_update_offer_crossed_by_the_callers_cancel_leaves_ahead_of_her_487() {
    let offer = Some(BOB_REOFFER);
    a_request_crossed_by_the_cancel("b2bua-update-ahead-of-487", InDialogMethod::Update, offer)
        .await;
}

#[tokio::test(start_paused = true)]
async fn an_info_crossed_by_the_callers_cancel_leaves_ahead_of_her_487() {
    a_request_crossed_by_the_cancel("b2bua-info-ahead-of-487", InDialogMethod::Info, None).await;
}
