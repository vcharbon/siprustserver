//! The session timers of a call that gains a third party (ADR-0094): a transfer's
//! target and a reroute's replacement take the timer of the side they join, the
//! caller keeps hers through it, and a media server takes none.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{default_call_refer, route_to, route_to_processing_refer};
use b2bua::decision::{
    CallReleaseResponse, NewCallResponse, ReleaseOutcome, RouteDecision, ScriptedDecisionEngine,
};
use b2bua_harness::{hangup, settle_until, B2buaScene, B2buaSut};
use call::features::SessionTimers;
use call::{RefreshedBy, ReleaseEventKind, TerminationCause, TimeoutKind, TimerType};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::second_invite::TOO_SMALL;
use super::timed::{asks, due_in, every, offers, runs, up, Lines, RELAY_WINDOW};

const CAROL_PORT: u16 = 5677;
const WITHOUT_UPDATE: (&str, &str) = ("Allow", "INVITE, ACK, CANCEL, BYE");
const HALF: Duration = Duration::from_secs(300);
/// The rerouted call's maximum duration: past the first refresh, by less than its
/// first retransmission.
const CAP_MS: i64 = 300_400;

/// carol's description, version `version` of her session.
fn carols(version: u32) -> String {
    ANSWER_SDP.replace("bob 1 1", &format!("carol 1 {version}"))
}

/// alice's description, version `version` of hers.
fn alices(version: u32) -> String {
    OFFER_SDP.replace("alice 1 1", &format!("alice 1 {version}"))
}

fn timed_on_both_sides(mut route: RouteDecision) -> RouteDecision {
    route.features.session_timers = Some(SessionTimers { caller: every(600), callee: every(600) });
    route
}

async fn carol(s: &B2buaScene) -> Agent {
    s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await.transfer_target()
}

/// carol refuses the interval she is asked, then takes the call at her floor of 1200
/// seconds, her 2xx stating `answered` beside her session.
async fn takes_the_second(carol: &Agent, answered: Lines<'_>) {
    let mut first = carol.receive("INVITE").await;
    assert_eq!(asks(first.request(), HeaderName::SessionExpires), ["600"]);
    first.respond(422, TOO_SMALL).with_header("Min-SE", "1200").await;
    carol.receive("ACK").await;
    let mut second = carol.receive("INVITE").await;
    assert_eq!(asks(second.request(), HeaderName::SessionExpires), ["1200"]);
    let ok = second.respond(200, "OK").with_sdp(&carols(1));
    answered.iter().fold(ok, |r, (name, value)| r.with_header(name, value)).await;
}

/// `realign`, offering alice carol's session, is answered.
async fn realigned(s: &B2buaScene, mut realign: ServerTxn, version: u32) {
    let answer = realign.respond(200, "OK").with_sdp(&alices(version));
    answer.with_header(WITHOUT_UPDATE.0, WITHOUT_UPDATE.1).await;
    s.alice.receive("ACK").await;
}

/// The next NOTIFY bob reads of the transfer reports `sipfrag`.
async fn bob_is_told(s: &B2buaScene, sipfrag: &str) {
    let mut notify = s.bob.receive("NOTIFY").await;
    let told = String::from_utf8_lossy(notify.request().body()).into_owned();
    assert!(told.starts_with(sipfrag), "{told}");
    notify.respond(200, "OK").await;
}

/// bob transfers alice to carol. Her 422 is no answer of hers to him, and the
/// refresher's role she takes and leaves undone ends the call for alice and her.
#[tokio::test(start_paused = true)]
async fn a_transfer_target_takes_the_timer_and_its_expiry_ends_the_call() {
    let s = B2buaScene::with_b2bua("own-timer-transfer", |bob_port| {
        let decide = move |_: &_| {
            let route = route_to_processing_refer("127.0.0.1", bob_port);
            NewCallResponse::Route(timed_on_both_sides(route))
        };
        let engine = ScriptedDecisionEngine::builder().fallback(decide);
        B2buaSut::builder(Arc::new(engine.on_refer(default_call_refer).build()))
            .tune(|c| c.keepalive_interval_sec = 3600)
    })
    .await;
    let carol = carol(&s).await;
    let mut call = up(&s, &[], &[]).await;
    s.h.advance(Duration::from_secs(100)).await;
    let destination = format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"127.0.0.1","port":{CAROL_PORT}}}}}"#
    );
    let refer = call.bob.send_request(InDialogMethod::Refer);
    let refer = refer.with_header("Refer-To", &format!("<sip:carol@127.0.0.1:{CAROL_PORT}>"));
    let mut refer = refer.with_header("X-Api-Call", &destination).send().await;
    refer.expect(202).await;
    bob_is_told(&s, "SIP/2.0 100").await;
    let she_refreshes = [("Require", "timer"), ("Session-Expires", "1200;refresher=uas")];
    takes_the_second(&carol, &she_refreshes).await;
    carol.receive("ACK").await;
    bob_is_told(&s, "SIP/2.0 200").await;
    assert_eq!(due_in(&s, "a", &TimerType::SessionRefresh), Some(199), "her own goes on");
    assert_eq!(due_in(&s, "a", &TimerType::SessionExpiry), Some(467));

    let mut offers_her = carol.receive("INVITE").await;
    let ok = offers_her.respond(200, "OK").with_sdp(&carols(2));
    she_refreshes.iter().fold(ok, |r, (name, value)| r.with_header(name, value)).await;
    realigned(&s, s.alice.receive("INVITE").await, 2).await;
    carol.receive("ACK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    s.h.advance(RELAY_WINDOW).await;
    assert_eq!(runs(&s, "a"), Some((600, RefreshedBy::Us)));
    assert_eq!(runs(&s, "b-2"), Some((1200, RefreshedBy::Peer)));

    for _ in 0..3 {
        s.h.advance(HALF).await;
        let refresh = s.alice.receive("INVITE").await;
        realigned(&s, refresh, 2).await;
    }
    let left = due_in(&s, "b-2", &TimerType::SessionExpiry).expect("her session ends");
    assert!((265..268).contains(&left), "counted from her answer to the realign: {left}");
    s.h.advance(Duration::from_secs(left.unsigned_abs() - 1)).await;
    assert!(carol.take_queued().await.is_none());
    s.h.advance(Duration::from_secs(2)).await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    carol.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let ended = s.b2bua.cdr_records()[0].termination.as_ref().map(|t| t.cause);
    assert_eq!(ended, Some(TerminationCause::Timeout(TimeoutKind::SessionExpired)));
    assert!(s.bob.take_queued().await.is_none(), "bob left the call");
    let _report = s.finish().await;
}

/// alice's refresh is out when the call's maximum duration routes her to carol: the
/// re-INVITE offering her carol's session leaves once it is answered, and it is that
/// session each later refresh offers her.
#[tokio::test(start_paused = true)]
async fn a_reroute_waits_for_the_refresh_that_is_out() {
    let s = B2buaScene::with_b2bua("own-timer-reroute", |bob_port| {
        let decide = move |_: &_| {
            let mut route = timed_on_both_sides(route_to("127.0.0.1", bob_port));
            route.features.platform.max_duration_ms = CAP_MS;
            route.callback_context = Some("reroute".into());
            route.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(route)
        };
        let to_carol = |_: &_| {
            let route = timed_on_both_sides(route_to("127.0.0.1", CAROL_PORT));
            ReleaseOutcome::Respond(CallReleaseResponse::Route(route))
        };
        let engine = ScriptedDecisionEngine::builder().fallback(decide).on_release(to_carol);
        B2buaSut::builder(Arc::new(engine.build())).tune(|c| c.keepalive_interval_sec = 3600)
    })
    .await;
    let carol = carol(&s).await;
    let mut call = up(&s, &[WITHOUT_UPDATE], &[]).await;
    s.h.advance(HALF).await;
    s.bob.receive("UPDATE").await.respond(200, "OK").await;
    let mut refresh = s.alice.receive("INVITE").await;
    refresh.respond(100, "Trying").await;
    s.h.advance(Duration::from_millis(500)).await;
    takes_the_second(&carol, &[]).await;
    s.h.advance(RELAY_WINDOW).await;
    assert!(s.alice.take_queued().await.is_none(), "one INVITE at a time");

    realigned(&s, refresh, 1).await;
    let realign = s.alice.receive("INVITE").await;
    let held = realign.request().sdp().expect("an offer").to_vec();
    assert!(String::from_utf8_lossy(&held).contains("m=audio 20000 "), "carol's media");
    realigned(&s, realign, 2).await;
    carol.receive("ACK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    s.h.advance(RELAY_WINDOW).await;
    assert_eq!(runs(&s, "a"), Some((600, RefreshedBy::Us)));
    assert_eq!(runs(&s, "b-2"), Some((1200, RefreshedBy::Us)));

    for _ in 0..2 {
        s.h.advance(HALF).await;
        let refresh = s.alice.receive("INVITE").await;
        assert_eq!(refresh.request().sdp(), Some(held.as_slice()), "what she holds");
        realigned(&s, refresh, 2).await;
    }
    carol.receive("UPDATE").await.respond(200, "OK").await;
    hangup(&mut call.alice, &carol).await;
    let _report = s.finish().await;
}

/// The media server that plays to alice before bob is dialled is asked no timer and
/// told of none; bob is.
#[tokio::test(start_paused = true)]
async fn a_media_server_is_asked_no_timer() {
    let s = B2buaScene::with_b2bua("own-timer-media-leg", |bob_port| {
        let decide = move |_: &_| {
            let mut route = timed_on_both_sides(route_to("127.0.0.1", bob_port));
            let played = serde_json::json!({
                "clip_id": "intro-001",
                "mrf_host": "127.0.0.1",
                "mrf_port": CAROL_PORT,
                "dest_host": "127.0.0.1",
                "dest_port": bob_port,
                "defer_routing": true,
            });
            route.service_ext.insert("announcement".into(), played);
            NewCallResponse::Route(route)
        };
        let engine = ScriptedDecisionEngine::builder().fallback(decide).build();
        B2buaSut::builder(Arc::new(engine)).services(vec![announcement::service()])
    })
    .await;
    let mrf = s.h.agent("mrf", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let states_none = |request: &sip_message::SipRequest| {
        assert!(!offers(request));
        assert_eq!(asks(request, HeaderName::SessionExpires), Vec::<&str>::new());
        assert_eq!(asks(request, HeaderName::MinSe), Vec::<&str>::new());
    };
    let asked = [("Supported", "timer"), ("Session-Expires", "600"), ("Min-SE", "100")];
    let mut call = super::timed::invite(&s, &asked).send().await;
    let mut playing = mrf.receive("INVITE").await;
    states_none(playing.request());
    playing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    mrf.receive("ACK").await;
    call.expect(183).await;
    let mut play = mrf.receive("INFO").await;
    states_none(play.request());
    play.respond(200, "OK").await;
    let played = announcement::mscml::build_response(200);
    let mut his = playing.dialog();
    let done = his.send_request(InDialogMethod::Info);
    done.with_body(announcement::mscml::CONTENT_TYPE, played).send().await.expect(200).await;
    let mut bye = mrf.receive("BYE").await;
    states_none(bye.request());
    bye.respond(200, "OK").await;

    let mut dialled = s.bob.receive("INVITE").await;
    assert_eq!(asks(dialled.request(), HeaderName::SessionExpires), ["600"]);
    dialled.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut alice = call.ack().await;
    s.bob.receive("ACK").await;
    assert_eq!(runs(&s, "a"), Some((600, RefreshedBy::Us)));
    hangup(&mut alice, &s.bob).await;
    let _report = s.finish().await;
}
