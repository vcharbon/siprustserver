//! Requests the node refuses itself, arrived on the second home: each is
//! answered from the home it reached (RFC 3261 §18.2.2), whether it names no
//! call (§12.2.2, §9.2), no dialog of a live call's leg on that home, or is a
//! new call refused at admission.

use std::net::SocketAddr;
use std::time::Duration;

use super::OFFER_SDP;
use scenario_harness::{Agent, WaiverScope};
use sip_message::header::HeaderName;
use sip_message::SipMessage;

use super::wrong_home::{answered, answers, hang_up, routes, waive_writing};
use super::{TwoHomes, HOME_SOUTH, SOUTH};

/// A request `from` writes for a dialog and an INVITE no node holds, under
/// the Call-ID `call_id`: `method` in that dialog, or the INVITE's CANCEL.
fn naming_no_call(from: &Agent, method: &str, call_id: &str) -> Vec<u8> {
    let to_tag = if method == "CANCEL" { String::new() } else { ";tag=gone-1555".to_string() };
    format!(
        "{method} sip:1555@{home} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {via};branch=z9hG4bK-{call_id}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:carol@{via}>;tag=carol-1555\r\n\
         To: <sip:1555@{home}>{to_tag}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 2 {method}\r\n\
         Content-Length: 0\r\n\r\n",
        home = super::HOME_SOUTH,
        via = from.addr(),
    )
    .into_bytes()
}

/// Every datagram the node sent `to` left from `home`; how many there were.
fn sent_from(run: &TwoHomes, to: SocketAddr, home: SocketAddr) -> usize {
    let entries = run.h.snapshot_report().entries();
    let sent: Vec<_> = entries.iter().filter(|e| e.to == to).collect();
    assert!(sent.iter().all(|e| e.from == home), "each leaves from {home}");
    sent.len()
}

/// carol sends the south home a BYE in a dialog no call holds and the CANCEL
/// of an INVITE it never received: each is answered 481 from the south home.
#[tokio::test(start_paused = true)]
async fn requests_naming_no_call_on_the_second_home_are_answered_from_it() {
    let run = TwoHomes::start("two-homes-no-call", routes).await;
    waive_writing(&run, "carol");
    let south = run.sut.home_addr(SOUTH);
    for (method, call_id) in [("BYE", "gone-bye-1555"), ("CANCEL", "gone-cancel-1555")] {
        let request = naming_no_call(&run.carol, method, call_id);
        run.carol.try_send_datagram(&request, south).await.expect("carol's request leaves");
    }
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(answers(&run.carol).await, vec![481, 481], "each names no call");
    assert_eq!(
        sent_from(&run, run.carol.addr(), south),
        2,
        "both answers leave from the south home"
    );
    run.finish().await;
}

/// bob sends the south home, where his leg lives, a BYE under his leg's
/// Call-ID and call mark whose tags name no dialog of it: the call's dialog
/// gate refuses it 481 from the south home (RFC 3261 §12.2.2), and the call
/// lives on until alice hangs up.
#[tokio::test(start_paused = true)]
async fn a_request_the_dialog_gate_refuses_on_the_second_home_is_answered_from_it() {
    let run = TwoHomes::start("two-homes-dialog-gate-refusal", routes).await;
    waive_writing(&run, "bob");
    let (stated, mut dialog) = answered(&run).await;
    let south = run.sut.home_addr(SOUTH);
    let bye = format!(
        "BYE {target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {via};branch=z9hG4bK-unknown-tags\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:bob@{via}>;tag=bob-1555\r\n\
         To: <sip:1555@{home}>;tag=unknown-1555\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 9 BYE\r\n\
         Content-Length: 0\r\n\r\n",
        target = stated.bobs_target,
        via = run.bob.addr(),
        home = super::HOME_SOUTH,
        call_id = stated.bobs_call_id,
    );
    run.bob.try_send_datagram(bye.as_bytes(), south).await.expect("bob's BYE leaves");
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(answers(&run.bob).await, vec![481], "its tags name no dialog of his leg");
    assert!(run.alice.take_queued().await.is_none(), "nothing reaches alice");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// The node holds one call-setup token, which alice's call takes: carol's
/// new call on the south home is refused at admission, 503 from the south
/// home.
#[tokio::test(start_paused = true)]
async fn a_new_call_refused_at_admission_on_the_second_home_is_answered_from_it() {
    let run = TwoHomes::start_with("two-homes-refused-at-admission", routes, |sut| {
        sut.tune(|c| {
            c.cps_bucket_size = 1;
            c.cps_bucket_rate = 0;
        })
    })
    .await;
    let (_, mut dialog) = answered(&run).await;
    let south = run.sut.home_addr(SOUTH);
    let mut refused = run.carol.invite(&run.bob).with_sdp(OFFER_SDP).through(south).send().await;
    refused.expect(503).await;
    assert!(
        sent_from(&run, run.carol.addr(), south) >= 1,
        "the refusal leaves from the south home"
    );
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// carol sends the south home an OPTIONS whose Max-Forwards no parser reads:
/// the layer refuses it 400 from the south home, its Warning naming that
/// home (RFC 3261 §20.43).
#[tokio::test(start_paused = true)]
async fn a_request_no_parser_reads_on_the_second_home_is_refused_naming_it() {
    let run = TwoHomes::start("two-homes-parse-refusal", routes).await;
    let why = "the malformed request is the one refused";
    run.h.waive(WaiverScope::rule("max-forwards", why).on_party("carol"));
    let (south, via) = (run.sut.home_addr(SOUTH), run.carol.addr());
    let bad = format!(
        "OPTIONS sip:1555@{HOME_SOUTH} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {via};branch=z9hG4bK-malformed-1555\r\n\
         Max-Forwards: abc\r\n\
         From: <sip:carol@{via}>;tag=carol-1555\r\n\
         To: <sip:1555@{HOME_SOUTH}>\r\n\
         Call-ID: malformed-1555\r\n\
         CSeq: 1 OPTIONS\r\n\
         Content-Length: 0\r\n\r\n"
    );
    run.carol.try_send_datagram(bad.as_bytes(), south).await.expect("carol's OPTIONS leaves");
    run.h.advance(Duration::from_millis(500)).await;
    let mut refusals = Vec::new();
    while let Some(SipMessage::Response(resp)) = run.carol.take_queued().await {
        let warnings =
            resp.raw_text(HeaderName::Warning).map(|w| w.to_string()).collect::<Vec<_>>();
        refusals.push((resp.status(), warnings));
    }
    let warning = format!("399 {HOME_SOUTH} ");
    assert_eq!(refusals.len(), 1, "one refusal: {refusals:?}");
    let (status, warnings) = &refusals[0];
    assert_eq!(*status, 400, "{refusals:?}");
    assert!(!warnings.is_empty(), "a Warning: {refusals:?}");
    assert!(warnings.iter().all(|w| w.starts_with(&warning)), "{warnings:?}");
    assert_eq!(sent_from(&run, via, south), 1, "the refusal leaves from the south home");
    run.finish().await;
}
