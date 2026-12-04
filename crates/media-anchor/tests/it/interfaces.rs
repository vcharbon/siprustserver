//! The relay interface each side of a call's session opens on, as its route
//! states it: the side facing the caller on the caller's, the side facing
//! every leg the call dials on the callee's, a side the route leaves unnamed
//! on the relay's choice. A side's interface is fixed for the session's
//! life: a failover route asks no second opening, whatever it states. The
//! simulated relay has one address, so the recorded opening is the proof of
//! the interfaces and the media crossing that of the session.

use std::sync::Arc;

use b2bua::anchor::{MediaInterfaces, Open};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{B2buaSut, B2buaSutBuilder};
use media_harness::ClipName;
use media_relay_core::Side;
use scenario_harness::callflow;

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, OFFER, PAIR};

/// Each party heard the other.
const BOTH_WAYS: (Option<ClipName>, Option<ClipName>) =
    (Some(ClipName::Bob), Some(ClipName::Alice));

/// The port carol, the failover destination, listens on.
const CAROL_PORT: u16 = 5072;
const CAROL_MEDIA: &str = "198.51.100.30:5006";
/// Carol's answer: the stream received at [`CAROL_MEDIA`].
const CAROL_ANSWER: &str = "v=0\r\no=carol 3108844564 3108844564 IN IP4 198.51.100.30\r\n\
                            s=-\r\nc=IN IP4 198.51.100.30\r\nt=0 0\r\nm=audio 5006 RTP/AVP 0\r\n";

/// The interfaces `caller` and `callee` name, each side's own.
fn interfaces(caller: Option<&str>, callee: Option<&str>) -> MediaInterfaces {
    MediaInterfaces { caller: caller.map(Into::into), callee: callee.map(Into::into) }
}

/// A B2BUA routing every call to bob at `bob_port`, its route's features
/// stating `stated`.
fn routed_with(bob_port: u16, stated: Option<MediaInterfaces>) -> B2buaSutBuilder {
    let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
        let mut route = route_to("127.0.0.1", bob_port);
        route.features.media_interfaces = stated.clone();
        NewCallResponse::Route(route)
    });
    B2buaSut::builder(Arc::new(decision.build()))
}

/// The interface each opening named, the caller's side first.
fn sides(openings: &[Open]) -> Vec<(Option<&str>, Option<&str>)> {
    openings
        .iter()
        .map(|open| (open.caller.interface.as_deref(), open.callee.interface.as_deref()))
        .collect()
}

/// A call from alice to bob through a B2BUA whose route states `stated`:
/// media crosses both ways, the call ends with bob's BYE and every session
/// is released; the openings the B2BUA asked of the relay.
async fn opened_with(name: &str, stated: Option<MediaInterfaces>) -> Vec<Open> {
    let anchored = Anchored::with(name, 8, |port| routed_with(port, stated)).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "media crosses both ways");
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    let openings = anchored.openings();
    anchored.finish().await;
    openings
}

#[tokio::test(start_paused = true)]
async fn a_route_stating_both_interfaces_opens_each_side_on_its_own() {
    let stated = interfaces(Some("inner"), Some("outer"));
    let openings = opened_with("anchored-interfaces-both", Some(stated)).await;
    assert_eq!(sides(&openings), [(Some("inner"), Some("outer"))]);
}

#[tokio::test(start_paused = true)]
async fn a_route_stating_the_callers_interface_alone_leaves_the_callees_side_to_the_relay() {
    let stated = interfaces(Some("inner"), None);
    let openings = opened_with("anchored-interfaces-caller", Some(stated)).await;
    assert_eq!(sides(&openings), [(Some("inner"), None)]);
}

#[tokio::test(start_paused = true)]
async fn a_route_stating_the_callees_interface_alone_leaves_the_callers_side_to_the_relay() {
    let stated = interfaces(None, Some("outer"));
    let openings = opened_with("anchored-interfaces-callee", Some(stated)).await;
    assert_eq!(sides(&openings), [(None, Some("outer"))]);
}

/// A route stating no interface asks the opening a call asked before the
/// route could state one: its session and pair, no side named.
#[tokio::test(start_paused = true)]
async fn a_route_stating_no_interface_asks_the_bare_opening() {
    let openings = opened_with("anchored-interfaces-none", None).await;
    let [open] = openings.as_slice() else { panic!("one opening: {openings:?}") };
    assert_eq!(*open, Open::new(open.session.clone(), PAIR));
}

/// Bob answers 503; the failure consult routes the call to carol, its route
/// stating other interfaces. The session the first route opened is the
/// call's to its end: no second opening, its sides on the first route's
/// interfaces, and carol's media crosses on it both ways.
#[tokio::test(start_paused = true)]
async fn a_failover_keeps_the_interfaces_the_session_opened_on() {
    let first = interfaces(Some("inner"), Some("outer"));
    let anchored = Anchored::with("anchored-interfaces-failover", 8, move |bob_port| {
        let decision = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob_port);
                route.callback_context = Some("ctx".into());
                route.features.media_interfaces = Some(first.clone());
                NewCallResponse::Route(route)
            })
            .on_failure(move |_| {
                let mut route = route_to("127.0.0.1", CAROL_PORT);
                route.features.media_interfaces = Some(interfaces(None, Some("elsewhere")));
                CallTreatment::Route(route)
            })
            .build();
        B2buaSut::builder(Arc::new(decision))
    })
    .await;
    let scene = &anchored.scene;
    let carol = scene.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    scene.bob.receive("INVITE").await.respond(503, "Service Unavailable").await;
    scene.bob.receive("ACK").await;
    let mut second = carol.receive("INVITE").await;
    second.respond(200, "OK").with_sdp(CAROL_ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    carol.receive("ACK").await;
    assert_eq!(anchored.stated(Side::B).await, Some(CAROL_MEDIA.parse().unwrap()));

    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let carol_media = anchored.player("carol-media", CAROL_MEDIA).await;
    assert_eq!(anchored.exchange(&alice, &carol_media).await, BOTH_WAYS, "the media crosses");
    alice.stop().await;
    carol_media.stop().await;
    let mut bye = dialog.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    let openings = anchored.openings();
    assert_eq!(sides(&openings), [(Some("inner"), Some("outer"))], "one opening, the first's");
    anchored.finish().await;
}
