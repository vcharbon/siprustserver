//! A call whose decision states no session timer: the stack runs none on
//! either leg and arms no deadline of one, whether its parties run their own
//! through it or not.

use std::time::Duration;

use b2bua_harness::{B2buaScene, B2buaSut};
use call::{Call, TimerType};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use sip_message::generators::InDialogMethod;

/// The probe's production period: a call at rest for that long is probed.
const KEEPALIVE: Duration = Duration::from_secs(300);

const CALL_ID: &str = "unstated-timer@127.0.0.1";
const FROM_TAG: &str = "unstated-caller";

/// The call as it stands holds no timer of the stack's own and no deadline of
/// one, and is probed.
#[track_caller]
fn runs_no_timer(call: &Call) {
    for leg in std::iter::once(&call.a_leg).chain(&call.b_legs) {
        assert_eq!(leg.session_timer, None, "leg {}", leg.leg_id);
    }
    let armed: Vec<_> = call.timers.iter().map(|t| t.timer_type()).collect();
    assert!(armed.contains(&&TimerType::Keepalive), "{armed:?}");
    for own in [TimerType::SessionRefresh, TimerType::SessionExpiry] {
        assert!(!armed.contains(&&own), "{armed:?}");
    }
}

/// alice's call to bob, each of her requests and his answers stating `offer`
/// and `answer`: answered, refreshed by her, probed, and ended by her.
async fn a_call_at_rest(name: &str, offer: &[(&str, &str)], answer: &[(&str, &str)]) {
    let s = B2buaScene::with_b2bua(name, |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .tune(|c| c.keepalive_interval_sec = KEEPALIVE.as_secs().cast_signed())
    })
    .await;
    let call_ref = call::derive_call_ref("w0", CALL_ID, FROM_TAG);
    let standing = || s.b2bua.live_call(&call_ref).expect("the call is live");

    let mut invite = s.alice.invite(&s.bob).identity(CALL_ID, FROM_TAG).with_sdp(OFFER_SDP);
    for (name, value) in offer {
        invite = invite.with_header(name, value);
    }
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let mut ok = uas.respond(200, "OK").with_sdp(ANSWER_SDP);
    for (name, value) in answer {
        ok = ok.with_header(name, value);
    }
    ok.await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    runs_no_timer(&standing());

    let mut update = dialog.send_request(InDialogMethod::Update);
    for (name, value) in offer {
        update = update.with_header(name, value);
    }
    let mut refresh = update.send().await;
    let mut taken = s.bob.receive("UPDATE").await;
    let mut ok = taken.respond(200, "OK");
    for (name, value) in answer {
        ok = ok.with_header(name, value);
    }
    ok.await;
    refresh.expect(200).await;
    runs_no_timer(&standing());

    s.h.advance(KEEPALIVE).await;
    s.alice.receive("OPTIONS").await.respond(200, "OK").await;
    s.bob.receive("OPTIONS").await.respond(200, "OK").await;
    runs_no_timer(&standing());

    s.hangup(&mut dialog).await;
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_plain_call_arms_no_session_timer() {
    a_call_at_rest("unstated-timer-plain", &[], &[]).await;
}

#[tokio::test(start_paused = true)]
async fn a_call_whose_parties_run_their_own_timer_arms_none_of_the_stacks() {
    let offer = [("Supported", "timer"), ("Session-Expires", "1800;refresher=uac")];
    let answer = [("Require", "timer"), ("Session-Expires", "1800;refresher=uac")];
    a_call_at_rest("unstated-timer-relayed", &offer, &answer).await;
}
