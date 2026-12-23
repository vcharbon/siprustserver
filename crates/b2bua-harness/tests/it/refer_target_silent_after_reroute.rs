//! A blind transfer whose target C rings on while the call's maximum duration
//! reroutes the transferee A to D. The reroute bridges A to D and releases the
//! referrer B, so when the transfer's overall timeout ends C's attempt A has a
//! live peer: C is CANCELled (RFC 3261 §9.1) and A and D talk on.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{default_call_refer, route_to};
use b2bua::decision::{
    CallReleaseResponse, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{hangup, settle_until, B2buaSut};
use call::features::ReferFeature;
use call::ReleaseEventKind;
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
const DAVE_ANSWER: &str = "v=0\r\no=dave 7 7 IN IP4 192.0.2.40\r\ns=-\r\nc=IN IP4 192.0.2.40\r\nt=0 0\r\nm=audio 40000 RTP/AVP 8\r\n";
/// A's answer to the re-INVITE carrying [`DAVE_ANSWER`].
const ALICE_REALIGNED: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(5);
/// The transfer's overall timeout.
const OVERALL: Duration = Duration::from_secs(20);

#[tokio::test(start_paused = true)]
async fn a_target_ringing_past_the_overall_timeout_leaves_the_rerouted_call_up() {
    let h = Harness::with_transit_delay("refer-overall-timeout-after-reroute", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let charlie = h.agent_auto("charlie").await.transfer_target();
    let dave = h.agent_auto("dave").await;
    let (b, d) = (bob.addr(), dave.addr());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let mut r = route_to(&b.ip().to_string(), b.port());
            r.features.refer = Some(ReferFeature::default());
            r.features.platform.max_duration_ms = CAP.as_millis() as i64;
            r.callback_context = Some("ctx-release".into());
            r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(r)
        })
        .on_refer(default_call_refer)
        .on_release(move |_req| {
            let to_d = route_to(&d.ip().to_string(), d.port());
            ReleaseOutcome::Respond(CallReleaseResponse::Route(to_d))
        })
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.refer_overall_safety_sec = OVERALL.as_secs() as i64;
        })
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let mut call = alice.invite(&bob).with_sdp(ALICE_OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(BOB_ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let c = charlie.addr();
    let x_api_call = format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"{}","port":{}}}}}"#,
        c.ip(),
        c.port()
    );
    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:charlie@{c}>"))
        .with_header("X-Api-Call", &x_api_call)
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    let mut ringing = charlie.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;

    h.advance(CAP).await;
    dave.receive("INVITE").await.respond(200, "OK").with_sdp(DAVE_ANSWER).await;
    dave.receive("ACK").await;
    let mut realign = alice.receive("INVITE").await;
    realign.respond(200, "OK").with_sdp(ALICE_REALIGNED).await;
    alice.receive("ACK").await;
    bob.receive("BYE").await.respond(200, "OK").await;

    h.advance(OVERALL - CAP).await;
    charlie.receive("CANCEL").await.respond(200, "OK").await;
    ringing.respond(487, "Request Terminated").await;
    charlie.receive("ACK").await;
    let bye = alice.try_receive_tolerating("BYE", &[]).await;
    assert!(bye.is_none(), "A and D keep their session");

    hangup(&mut alice_dialog, &dave).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
