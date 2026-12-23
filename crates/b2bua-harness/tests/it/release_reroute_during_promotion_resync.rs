//! A call whose maximum duration reroutes it to C while the caller A holds the
//! stack's own resync re-INVITE, sent because B's 200 steers media otherwise
//! than his early media, promoted to her 200. C's 200 is the reroute's, and
//! the re-INVITE carrying its answer to A waits for her final to the resync
//! (RFC 3261 §14.1), leaves once that final is ACKed, and the call goes on
//! between A and C.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{route_to, route_to_with_18x};
use b2bua::decision::{
    CallReleaseResponse, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use call::ReleaseEventKind;
use scenario_harness::Harness;

use crate::common::sdp::apart_from_origin;

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// B's answer in his 200, which the resync offers A.
const BOB_FINAL: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
const ALICE_RESYNCED: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
const CAROL_ANSWER: &str = "v=0\r\no=carol 7 7 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
const ALICE_REALIGNED: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";

/// The maximum duration of the A-B call, short enough for A's INVITE client to
/// be still waiting on her final.
const CAP: Duration = Duration::from_secs(2);
/// Past every round trip of the reroute on the harness's 1 ms hops.
const SETTLED: Duration = Duration::from_millis(50);

#[tokio::test(start_paused = true)]
async fn the_realign_waits_for_the_answer_to_the_resync() {
    let h = Harness::with_transit_delay("reroute-realign-awaits-resync-answer", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let carol = h.agent_auto("carol").await;
    let (b, c) = (bob.addr(), carol.addr());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let strategy = RelayFirst18xStrategy::PromotePemTo200;
            let mut r = route_to_with_18x(&b.ip().to_string(), b.port(), strategy);
            r.features.platform.max_duration_ms = CAP.as_millis() as i64;
            r.callback_context = Some("ctx-release".into());
            r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(r)
        })
        .on_release(move |_req| {
            let to_c = route_to(&c.ip().to_string(), c.port());
            ReleaseOutcome::Respond(CallReleaseResponse::Route(to_c))
        })
        .build();
    let mut b2bua = B2buaSut::builder(Arc::new(decision))
        .tune(|c| c.keepalive_interval_sec = 3_600)
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let mut call = alice.invite(&bob).with_sdp(ALICE_OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(BOB_EARLY)
        .await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    uas.respond(200, "OK").with_sdp(BOB_FINAL).await;
    bob.receive("ACK").await;
    let mut resync = alice.receive("INVITE").await;
    resync.respond(100, "Trying").await;

    h.advance(CAP).await;
    let mut carol_uas = carol.receive("INVITE").await;
    carol_uas.respond(200, "OK").with_sdp(CAROL_ANSWER).await;
    carol.receive("ACK").await;
    h.advance(SETTLED).await;
    assert_eq!(b2bua.take_model_violations(), Vec::<String>::new(), "no re-INVITE is refused");

    resync.respond(200, "OK").with_sdp(ALICE_RESYNCED).await;
    alice.receive("ACK").await;
    h.advance(SETTLED).await;
    let realign = alice.try_receive_tolerating("INVITE", &[]).await;
    let mut realign = realign.expect("the re-INVITE carrying C's answer leaves");
    assert_eq!(
        apart_from_origin(&String::from_utf8_lossy(realign.request().body())),
        apart_from_origin(CAROL_ANSWER),
        "it carries C's answer",
    );
    realign.respond(200, "OK").with_sdp(ALICE_REALIGNED).await;
    alice.receive("ACK").await;
    bob.receive("BYE").await.respond(200, "OK").await;

    let mut bye = alice_dialog.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
