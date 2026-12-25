//! An offer a service has this stack make in a re-INVITE of its own, refused
//! for good while the call goes on, leaves the session as it was (RFC 3261
//! §14.1, RFC 3264 §8), as a relayed one does.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::rules::{
    Match, RuleAction, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef, SERVICE_LAYER,
};
use b2bua_harness::{settle_until, B2buaSut};
use b2bua_sdk::model::Body;
use call::Direction;
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;

fn audio(user: &str, version: u64, port: u16) -> String {
    format!(
        "v=0\r\no={user} 1 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\n"
    )
}

/// The caller's MESSAGE answered here, and a re-INVITE offering the callee
/// audio and video in her name.
fn offer_a_video(ctx: &RuleContext) -> Option<RuleHandleResult> {
    let offer = audio("alice", 2, 10002) + "m=video 10004 RTP/AVP 96\r\n";
    Some(RuleHandleResult::new(vec![
        RuleAction::Respond { status: 200, reason: "OK".into(), body: vec![], content_type: None },
        RuleAction::SendRequestToLeg {
            leg_id: ctx.call.b_legs().first()?.leg_id.clone(),
            method: "INVITE".into(),
            body: Some(Body::from_leg(offer.into_bytes(), "a")),
            headers: vec![],
        },
    ]))
}

fn rules() -> Vec<RuleDefinition> {
    vec![RuleDefinition {
        id: "offer-a-video",
        layer: SERVICE_LAYER,
        overrides: &[],
        matcher: Match::request().method("MESSAGE").direction(Direction::FromA),
        handle: offer_a_video,
        machine: None,
        active_states: &[],
        transitions: &[],
        effects: &[],
        teardown: false,
    }]
}

/// bob refuses the video 488: alice's next offer, audio alone, reaches him
/// with no other stream.
#[tokio::test(start_paused = true)]
async fn a_stream_of_an_own_offer_refused_for_good_is_gone() {
    let h = Harness::new("sdp-own-offer-refused");
    let alice = h.agent("alice", "127.0.0.1:7751").await;
    let bob = h.agent("bob", "127.0.0.1:7752").await;
    let decision = ScriptedDecisionEngine::builder()
        .fallback(|_req| NewCallResponse::Route(route_to("127.0.0.1", 7752)))
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .services(vec![ServiceDef { id: "offer-a-video", init: |_| None, rules }])
        .start(&h, "b2bua", "127.0.0.1:7753")
        .await;
    let invite = alice.invite(&bob).with_sdp(&audio("alice", 1, 10000));
    let mut call = invite.through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&audio("bob", 1, 20000)).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut message = dialog.send_request(InDialogMethod::Message).send().await;
    message.expect(200).await;
    let mut own = bob.receive("INVITE").await;
    own.respond(488, "Not Acceptable Here").await;
    bob.receive("ACK").await;

    let offer = audio("alice", 2, 10006);
    let mut reinvite = dialog.request(InDialogMethod::Invite, Some(&offer)).await;
    let mut at_bob = bob.receive("INVITE").await;
    let received = String::from_utf8_lossy(at_bob.request().body()).into_owned();
    let streams: Vec<&str> = received.lines().filter(|l| l.starts_with("m=")).collect();
    assert_eq!(streams, ["m=audio 10006 RTP/AVP 0"], "her one stream");
    at_bob.respond(200, "OK").with_sdp(&audio("bob", 2, 20002)).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    h.finish().await;
}
