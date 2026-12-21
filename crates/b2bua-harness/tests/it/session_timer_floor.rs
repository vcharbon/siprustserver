//! The floor under the session interval (RFC 4028 §4, §5): no session runs
//! on an interval below 90 seconds. A request that supports the timer and
//! asks less is refused 422 stating the floor, and its callee hears nothing
//! (§8.1); one that does not support it is relayed with the interval raised
//! to the floor (§8.1), so its UAS never sees a sub-floor interval. A
//! refresh in the dialog meets the same floor. The caller's sub-floor
//! request is the target of each test, waived on her lane.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Dialog, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::{SipRequest, SipResponse};

/// Past a request's two hops through the stack to the peer and short of its
/// first retransmission (RFC 3261 §17.1.2.2, T1).
const RELAY_WINDOW: Duration = Duration::from_millis(300);

const REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";

const RULE: &str = "session-expires-at-least-min-se";

fn request_values(req: &SipRequest, name: &str) -> Vec<String> {
    req.raw(HeaderName::from(name)).map(str::to_string).collect()
}

fn response_values(resp: &SipResponse, name: &str) -> Vec<String> {
    resp.raw(HeaderName::from(name)).map(str::to_string).collect()
}

/// Waive alice's sub-floor request: it is the input each test states.
fn waive_alice(s: &B2buaScene) {
    s.h.waive(
        WaiverScope::rule(
            RULE,
            "alice deliberately asks an interval below the 90-second floor: the stack's answer \
             to it is what this test asserts",
        )
        .on_party("alice"),
    );
}

/// alice's call to bob, answered and acknowledged; her dialog and his.
async fn confirmed(s: &B2buaScene) -> (Dialog, Dialog) {
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let alice = call.ack().await;
    s.bob.receive("ACK").await;
    (alice, uas.dialog())
}

/// RFC 4028 §8.1: an INVITE supporting the timer and asking 60 seconds is
/// refused 422 with `Min-SE: 90`; bob is never dialled, and alice's retry
/// at the floor sets up.
#[tokio::test(start_paused = true)]
async fn a_sub_floor_interval_with_timer_draws_422_with_the_floor() {
    let s = B2buaScene::new("session-timer-floor-422").await;
    waive_alice(&s);

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER_SDP)
        .with_header("Supported", "timer")
        .with_header("Session-Expires", "60")
        .through(s.b2bua.addr)
        .send()
        .await;
    s.h.advance(RELAY_WINDOW).await;
    let dialled = s.bob.take_queued().await;
    assert!(dialled.is_none(), "bob is not dialled below the floor, got {dialled:?}");
    let refused = call.expect(422).await;
    assert_eq!(response_values(&refused, "Min-SE"), ["90"], "the 422 states the floor (§6)");

    let mut retry = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER_SDP)
        .with_header("Supported", "timer")
        .with_header("Session-Expires", "90")
        .with_header("Min-SE", "90")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(request_values(uas.request(), "Session-Expires"), ["90"]);
    uas.respond(200, "OK")
        .with_sdp(ANSWER_SDP)
        .with_header("Require", "timer")
        .with_header("Session-Expires", "90;refresher=uac")
        .await;
    retry.expect(200).await;
    let mut dialog = retry.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    settle_until(|| s.b2bua.cdr_records().len() == 2).await;
    assert_eq!(s.b2bua.cdr_records().len(), 2, "the refused call and the retry");
    let _report = s.finish().await;
}

/// RFC 4028 §8.1: an INVITE that does not support the timer cannot take a
/// 422, so its sub-floor interval and `Min-SE` reach bob raised to 90, the
/// interval's parameters kept.
#[tokio::test(start_paused = true)]
async fn a_sub_floor_interval_without_timer_is_raised_to_the_floor() {
    let s = B2buaScene::new("session-timer-floor-raise").await;
    waive_alice(&s);

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER_SDP)
        .with_header("Session-Expires", "60;refresher=uas")
        .with_header("Min-SE", "60")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(request_values(uas.request(), "Session-Expires"), ["90;refresher=uas"]);
    assert_eq!(request_values(uas.request(), "Min-SE"), ["90"]);
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let _report = s.finish().await;
}

/// RFC 4028 §5: a `Min-SE` is never below 90. An INVITE supporting the timer
/// with an interval above the floor and `Min-SE: 60` is no 422's occasion;
/// the INVITE this stack sends bob as his UAC states its own floor, `Min-SE:
/// 90`, and the interval unchanged, and the call sets up.
#[tokio::test(start_paused = true)]
async fn a_sub_floor_min_se_with_timer_reaches_the_callee_at_the_floor() {
    let s = B2buaScene::new("session-timer-floor-min-se").await;
    waive_alice(&s);

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER_SDP)
        .with_header("Supported", "timer")
        .with_header("Session-Expires", "1800")
        .with_header("Min-SE", "60")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(request_values(uas.request(), "Session-Expires"), ["1800"]);
    assert_eq!(request_values(uas.request(), "Min-SE"), ["90"]);
    uas.respond(200, "OK")
        .with_sdp(ANSWER_SDP)
        .with_header("Require", "timer")
        .with_header("Session-Expires", "1800;refresher=uac")
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let _report = s.finish().await;
}

/// RFC 4028 §8.1 on a refresh: a re-INVITE supporting the timer and asking
/// 60 seconds is refused 422 with `Min-SE: 90` and never reaches bob; the
/// refresh at the floor does.
#[tokio::test(start_paused = true)]
async fn a_sub_floor_reinvite_with_timer_draws_422_and_never_reaches_the_peer() {
    let s = B2buaScene::new("session-timer-floor-reinvite").await;
    waive_alice(&s);
    let (mut alice, _bob) = confirmed(&s).await;

    let mut refresh = alice
        .send_request(InDialogMethod::Invite)
        .with_sdp(REOFFER)
        .with_header("Supported", "timer")
        .with_header("Session-Expires", "60;refresher=uac")
        .send()
        .await;
    s.h.advance(RELAY_WINDOW).await;
    let relayed = s.bob.take_queued().await;
    assert!(relayed.is_none(), "the refresh is refused, not relayed; bob got {relayed:?}");
    let refused = refresh.expect(422).await;
    assert_eq!(response_values(&refused, "Min-SE"), ["90"], "the 422 states the floor (§6)");
    s.h.advance(RELAY_WINDOW).await;
    let after = s.bob.take_queued().await;
    assert!(after.is_none(), "nothing of the refused refresh reaches bob, got {after:?}");

    let mut retry = alice
        .send_request(InDialogMethod::Invite)
        .with_sdp(REOFFER)
        .with_header("Supported", "timer")
        .with_header("Session-Expires", "90;refresher=uac")
        .with_header("Min-SE", "90")
        .send()
        .await;
    let mut at_bob = s.bob.receive("INVITE").await;
    assert_eq!(request_values(at_bob.request(), "Session-Expires"), ["90;refresher=uac"]);
    at_bob.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    retry.expect(200).await;
    alice.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut alice).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let _report = s.finish().await;
}

/// RFC 4028 §8.1 on a refresh: an UPDATE that does not support the timer
/// reaches bob with its sub-floor interval raised to 90.
#[tokio::test(start_paused = true)]
async fn a_sub_floor_update_without_timer_is_raised_to_the_floor() {
    let s = B2buaScene::new("session-timer-floor-update").await;
    waive_alice(&s);
    let (mut alice, _bob) = confirmed(&s).await;

    let mut update = alice
        .send_request(InDialogMethod::Update)
        .with_header("Session-Expires", "60;refresher=uas")
        .send()
        .await;
    let mut at_bob = s.bob.receive("UPDATE").await;
    assert_eq!(request_values(at_bob.request(), "Session-Expires"), ["90;refresher=uas"]);
    assert_eq!(request_values(at_bob.request(), "Min-SE"), ["90"]);
    at_bob.respond(200, "OK").await;
    update.expect(200).await;
    s.hangup(&mut alice).await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let _report = s.finish().await;
}
