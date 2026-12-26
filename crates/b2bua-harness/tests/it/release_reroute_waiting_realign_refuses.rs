//! An UPDATE offer of a release reroute's replacement C while the re-INVITE
//! toward the caller A waits.
//!
//! The release route states an offer, so C's 2xx answers it and is ACKed at
//! once: C may offer again from then on (RFC 3264 §4). The re-INVITE giving A
//! C's description waits for her final to the displaced callee B's UPDATE offer.
//! It counts as an offer of the stack's on her dialog: C's UPDATE offer draws the
//! 491 it draws once that re-INVITE is at A (RFC 3311 §5.2), and reaches her when
//! C offers again after the reroute completed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    BodyUpdate, CallReleaseResponse, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::ReleaseEventKind;
use scenario_harness::callflow::hangup;
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// B's UPDATE offer.
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
/// The offer the release route states for the replacement INVITE.
const ROUTE_OFFER: &str = "v=0\r\no=route 5 5 IN IP4 192.0.2.40\r\ns=-\r\nc=IN IP4 192.0.2.40\r\nt=0 0\r\nm=audio 40000 RTP/AVP 8\r\n";
/// C's answer to [`ROUTE_OFFER`], then its UPDATE offer.
const CAROL_ANSWER: &str = "v=0\r\no=carol 7 7 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
const CAROL_MOVED: &str = "v=0\r\no=carol 7 8 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\n";
/// A's answers to B's UPDATE offer, to the re-INVITE and to C's UPDATE offer.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
const ALICE_THIRD: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";
const ALICE_FOURTH: &str = "v=0\r\no=alice 1 4 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10006 RTP/AVP 8\r\n";

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(60);
/// How long before [`CAP`] B's UPDATE leaves.
const LEAD: Duration = Duration::from_millis(100);
/// Past every round trip on the harness's 1 ms hops, short of the first repeat
/// of an UPDATE or of a 2xx (T1).
const SETTLED: Duration = Duration::from_millis(50);

/// The media port of each offer `stack` made `alice` in a request, no copy
/// counted.
fn ports_offered(h: &Harness, stack: SocketAddr, alice: SocketAddr) -> Vec<String> {
    let wire = h.wire_entries();
    let sent = wire.iter().filter(|e| e.from == stack && e.to == alice && e.reemit.is_none());
    let sent = sent.map(|e| String::from_utf8_lossy(&e.raw).into_owned());
    let requests = sent.filter(|m| m.starts_with("INVITE ") || m.starts_with("UPDATE "));
    let port = |m: String| Some(m.split_once("m=audio ")?.1.split(' ').next()?.to_string());
    requests.filter_map(port).collect()
}

#[tokio::test(start_paused = true)]
async fn the_waiting_realign_refuses_the_replacements_update_offer() {
    let h = Harness::with_transit_delay("reroute-waiting-realign-refuses-update", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let carol = h.agent_auto("carol").await;
    let (b, c) = (bob.addr(), carol.addr());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let mut r = route_to(&b.ip().to_string(), b.port());
            r.features.platform.max_duration_ms = CAP.as_millis() as i64;
            r.callback_context = Some("ctx-release".into());
            r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(r)
        })
        .on_release(move |_req| {
            let mut r = route_to(&c.ip().to_string(), c.port());
            r.update_body = BodyUpdate::Replace(ROUTE_OFFER.into());
            ReleaseOutcome::Respond(CallReleaseResponse::Route(r))
        })
        .build();
    let mut b2bua = B2buaSut::builder(Arc::new(decision))
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
        })
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let mut call = alice.invite(&bob).with_sdp(ALICE_OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(BOB_ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(CAP - LEAD).await;
    let mut his = uas.dialog().request(InDialogMethod::Update, Some(BOB_SECOND)).await;
    let mut held = alice.receive("UPDATE").await;
    let mut dialled = carol.receive("INVITE").await;
    dialled.respond(200, "OK").with_sdp(CAROL_ANSWER).await;
    carol.receive("ACK").await;
    let mut carol_dialog = dialled.dialog();

    let mut hers = carol_dialog.request(InDialogMethod::Update, Some(CAROL_MOVED)).await;
    h.advance(SETTLED).await;
    let offered = ports_offered(&h, b2bua.addr, alice.addr());
    assert_eq!(offered, ["20002"], "A holds B's offer alone until she answers it");
    hers.expect(491).await;

    held.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    his.expect(200).await;
    let mut realign = alice.receive("INVITE").await;
    realign.respond(200, "OK").with_sdp(ALICE_THIRD).await;
    alice.receive("ACK").await;
    bob.receive("BYE").await.respond(200, "OK").await;

    let mut again = carol_dialog.request(InDialogMethod::Update, Some(CAROL_MOVED)).await;
    alice.receive("UPDATE").await.respond(200, "OK").with_sdp(ALICE_FOURTH).await;
    again.expect(200).await;
    let offered = ports_offered(&h, b2bua.addr, alice.addr());
    assert_eq!(offered, ["20002", "30000", "30002"], "A ends on C's latest description");

    hangup(&mut alice_dialog, &carol).await;
    assert!(b2bua.take_model_violations().is_empty(), "no re-INVITE was refused");
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
