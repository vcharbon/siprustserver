//! A route's stated headers split by face: the call's sets for every leg the
//! call originates, `legs["a"]` for the originator's leg.
//!
//! - The originator's leg takes its own set in place of the call's on every
//!   message toward it, the provisional, the answer and a BYE included; the
//!   originated leg takes the call's set and none of the originator's.
//! - With no entry for the originator's leg, the call's every-message set
//!   reaches it too; an empty entry states nothing there.
//! - `launched_invite` is resolved against what `every_message` left on the
//!   originated leg's initial INVITE: one name stated in both carries the
//!   narrower scope's lines alone, once.
//! - A failover route that restates the first route's features, From and To,
//!   as the failure's snapshot holds them, states every scope again on the
//!   second leg and toward the originator.

use std::net::SocketAddr;
use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallTreatment, HeaderUpdate, NewCallResponse, RouteDecision, ScriptedDecisionEngine,
};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::StatedHeaders;
use scenario_harness::RunReport;
use sip_message::header::HeaderName;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE_REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
const CAROL_ANSWER: &str = "v=0\r\no=carol 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";

/// The originator's leg id.
const ORIGINATOR_LEG: &str = "a";

/// The second attempt's callee, dialled after bob's refusal.
const CAROL_PORT: u16 = 5071;

/// The From and To the first route states for the originated leg.
const STATED_FROM: &str = "\"Alice Example\" <sip:+15550100@example.com>";
const STATED_TO: &str = "<sip:+15550199@example.net>";

fn set(v: &[&str]) -> HeaderUpdate {
    HeaderUpdate::Set(v.iter().map(|l| l.to_string()).collect())
}

/// `X-Every` stated on every message of the call, and, when `originator` is
/// given, the originator's leg's own set.
fn split(originator: Option<StatedHeaders>) -> StatedHeaders {
    let mut stated = StatedHeaders::default();
    stated.every_message.insert("X-Every".into(), set(&["call"]));
    if let Some(own) = originator {
        stated.legs.insert(ORIGINATOR_LEG.into(), own);
    }
    stated
}

/// The originator's own set: `X-Caller` on every message of its leg.
fn originator_own() -> StatedHeaders {
    let mut own = StatedHeaders::default();
    own.every_message.insert("X-Caller".into(), set(&["caller"]));
    own
}

/// The scene whose every route to bob states `stated`.
async fn scene(name: &str, stated: StatedHeaders) -> B2buaScene {
    B2buaScene::with_b2bua(name, |bob_port| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob_port);
                route.features.stated_headers = Some(stated.clone());
                NewCallResponse::Route(route)
            })
            .build();
        B2buaSut::builder(Arc::new(engine))
    })
    .await
}

/// One datagram the SUT sent: its start line, CSeq, status and message.
struct Sent {
    start: String,
    cseq: String,
    status: Option<u16>,
    msg: SipMessage,
}

impl Sent {
    /// The lines of `name` the message carries, in order.
    fn lines(&self, name: &str) -> Vec<String> {
        let name = HeaderName::from(name);
        match &self.msg {
            SipMessage::Request(r) => r.raw(name).map(str::to_string).collect(),
            SipMessage::Response(r) => r.raw(name).map(str::to_string).collect(),
        }
    }

    fn what(&self) -> String {
        format!("`{}` ({})", self.start, self.cseq)
    }
}

/// Every datagram `from` sent `to` but a `100 Trying`, which no scope reaches.
fn sent(report: &RunReport, from: SocketAddr, to: SocketAddr) -> Vec<Sent> {
    report
        .entries()
        .iter()
        .filter(|e| e.from == from && e.to == to)
        .map(|e| {
            let msg = CustomParser::new().parse(&e.raw).expect("the SUT sends parseable SIP");
            let start = String::from_utf8_lossy(&e.raw).lines().next().unwrap_or("").to_string();
            let (cseq, status) = match &msg {
                SipMessage::Request(r) => {
                    (format!("{} {}", r.cseq().seq(), r.cseq().method().as_str()), None)
                }
                SipMessage::Response(r) => {
                    (format!("{} {}", r.cseq().seq(), r.cseq().method().as_str()), Some(r.status()))
                }
            };
            Sent { start, cseq, status, msg }
        })
        .filter(|s| s.status != Some(100))
        .collect()
}

/// Every message of `messages` carries exactly `expected` lines of `name`.
#[track_caller]
fn assert_every_message_carries(who: &str, messages: &[Sent], name: &str, expected: &[&str]) {
    assert!(!messages.is_empty(), "{who}: nothing sent");
    for m in messages {
        assert_eq!(m.lines(name), expected, "{who}: {} `{name}`", m.what());
    }
}

/// The start lines of `messages`, each with its CSeq, in order.
fn starts(messages: &[Sent]) -> Vec<String> {
    messages.iter().map(Sent::what).collect()
}

/// True iff `messages` holds a message whose start line begins `start` and
/// whose CSeq method is `method`.
fn holds(messages: &[Sent], start: &str, method: &str) -> bool {
    messages.iter().any(|m| m.start.starts_with(start) && m.cseq.ends_with(method))
}

/// The first message of `messages` whose start line begins `start`.
#[track_caller]
fn first<'a>(messages: &'a [Sent], start: &str) -> &'a Sent {
    match messages.iter().find(|m| m.start.starts_with(start)) {
        Some(found) => found,
        None => panic!("no `{start}` among {:?}", starts(messages)),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The originator's leg takes its own set, the originated leg the call's.
// ─────────────────────────────────────────────────────────────────────────────

/// A call that rings, answers, takes a re-INVITE from the caller, and is hung
/// up by the caller or by the callee; the wire each face received.
async fn split_call(name: &str, caller_hangs_up: bool) -> (Vec<Sent>, Vec<Sent>) {
    let s = scene(name, split(Some(originator_own()))).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut reinvite = alice_dialog.reinvite(Some(ALICE_REOFFER)).await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
    reinvite.expect(200).await;
    alice_dialog.ack(None).await;
    s.bob.receive("ACK").await;

    if caller_hangs_up {
        let mut bye = alice_dialog.bye().await;
        s.bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
    } else {
        let mut bob_dialog = uas.dialog();
        let mut bye = bob_dialog.bye().await;
        s.alice.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
    }

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    (sent(&report, b2bua, alice), sent(&report, b2bua, bob))
}

#[track_caller]
fn assert_split(to_alice: &[Sent], to_bob: &[Sent]) {
    assert_every_message_carries("toward the originator", to_alice, "X-Caller", &["caller"]);
    assert_every_message_carries("toward the originator", to_alice, "X-Every", &[]);
    assert_every_message_carries("toward the originated leg", to_bob, "X-Every", &["call"]);
    assert_every_message_carries("toward the originated leg", to_bob, "X-Caller", &[]);
}

#[tokio::test(start_paused = true)]
async fn the_originators_own_set_rides_its_face_when_the_callee_hangs_up() {
    let (to_alice, to_bob) = split_call("stated-leg-sets-callee-bye", false).await;
    for (start, method) in [("SIP/2.0 180 ", "INVITE"), ("SIP/2.0 200 ", "INVITE"), ("BYE ", "BYE")]
    {
        assert!(holds(&to_alice, start, method), "the caller got {start}: {:?}", starts(&to_alice));
    }
    let invites = to_bob.iter().filter(|m| m.start.starts_with("INVITE ")).count();
    assert_eq!(invites, 2, "the INVITE and the re-INVITE: {:?}", starts(&to_bob));
    assert_split(&to_alice, &to_bob);
}

#[tokio::test(start_paused = true)]
async fn the_calls_set_rides_the_originated_face_when_the_caller_hangs_up() {
    let (to_alice, to_bob) = split_call("stated-leg-sets-caller-bye", true).await;
    assert!(holds(&to_bob, "BYE ", "BYE"), "the callee got the BYE: {:?}", starts(&to_bob));
    assert!(holds(&to_alice, "SIP/2.0 200 ", "BYE"), "the caller's BYE answered");
    assert_split(&to_alice, &to_bob);
}

// ─────────────────────────────────────────────────────────────────────────────
// No entry for the originator's leg, and an empty one.
// ─────────────────────────────────────────────────────────────────────────────

/// An answered call the caller hangs up, under `stated`: what the caller
/// received.
async fn caller_face(name: &str, stated: StatedHeaders) -> Vec<Sent> {
    let s = scene(name, stated).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    sent(&report, b2bua, alice)
}

#[tokio::test(start_paused = true)]
async fn with_no_entry_for_the_originators_leg_the_calls_set_reaches_it() {
    let to_alice = caller_face("stated-leg-sets-no-entry", split(None)).await;
    assert_every_message_carries("toward the originator", &to_alice, "X-Every", &["call"]);
}

#[tokio::test(start_paused = true)]
async fn an_empty_entry_for_the_originators_leg_states_nothing_there() {
    let to_alice =
        caller_face("stated-leg-sets-empty-entry", split(Some(StatedHeaders::default()))).await;
    assert!(holds(&to_alice, "SIP/2.0 200 ", "INVITE"), "the answer: {:?}", starts(&to_alice));
    assert_every_message_carries("toward the originator", &to_alice, "X-Every", &[]);
}

// ─────────────────────────────────────────────────────────────────────────────
// One name in launched_invite and every_message.
// ─────────────────────────────────────────────────────────────────────────────

/// `X-Same` stated alike in both scopes; `X-Narrow` and `X-Gone` stated
/// otherwise in each, `X-Gone` removed from the initial INVITE.
fn both_scopes() -> StatedHeaders {
    let mut stated = StatedHeaders::default();
    stated.every_message.insert("X-Same".into(), set(&["same"]));
    stated.launched_invite.insert("X-Same".into(), set(&["same"]));
    stated.every_message.insert("X-Narrow".into(), set(&["every"]));
    stated.launched_invite.insert("X-Narrow".into(), set(&["launch-1", "launch-2"]));
    stated.every_message.insert("X-Gone".into(), set(&["every"]));
    stated.launched_invite.insert("X-Gone".into(), HeaderUpdate::Remove);
    stated
}

#[tokio::test(start_paused = true)]
async fn a_name_stated_in_both_scopes_rides_the_initial_invite_once_with_the_narrower_lines() {
    let s = scene("stated-leg-sets-both-scopes", both_scopes()).await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Same", "caller")
        .with_header("X-Narrow", "caller")
        .with_header("X-Gone", "caller")
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    let (b2bua, bob) = (s.b2bua.addr, s.bob.addr());
    let report = s.finish().await;
    let to_bob = sent(&report, b2bua, bob);
    let invite = first(&to_bob, "INVITE ");
    assert_eq!(invite.lines("X-Same"), ["same"], "one line, not one per scope");
    assert_eq!(invite.lines("X-Narrow"), ["launch-1", "launch-2"]);
    assert!(invite.lines("X-Gone").is_empty(), "the narrower removal takes the wider set off");
    let later: Vec<Sent> = to_bob.into_iter().filter(|m| !m.start.starts_with("INVITE ")).collect();
    assert!(holds(&later, "BYE ", "BYE"), "the BYE: {:?}", starts(&later));
    assert_every_message_carries("after the INVITE", &later, "X-Narrow", &["every"]);
    assert_every_message_carries("after the INVITE", &later, "X-Gone", &["every"]);
}

// ─────────────────────────────────────────────────────────────────────────────
// A failover route restating the first route's features.
// ─────────────────────────────────────────────────────────────────────────────

/// Every scope, the originator's leg's own set among them.
fn every_scope() -> StatedHeaders {
    let mut stated = split(Some(originator_own()));
    stated.launched_invite.insert("X-Launch".into(), set(&["launch-1", "launch-2"]));
    stated.launched_invite.insert("X-Gone".into(), HeaderUpdate::Remove);
    stated
}

/// The first route: bob, with `every_scope`, a From and a To of its own, and
/// a callback context so a failure consults the engine.
fn first_route(bob_port: u16) -> RouteDecision {
    let mut route = route_to("127.0.0.1", bob_port);
    route.new_from = Some(STATED_FROM.into());
    route.new_to = Some(STATED_TO.into());
    route.callback_context = Some("first".into());
    route.features.stated_headers = Some(every_scope());
    route
}

/// The failover route: carol, with the failed leg's From and To and the
/// call's features, each as the failure's snapshot holds it.
fn restating(req: &b2bua::decision::CallFailureRequest) -> CallTreatment {
    let failed = req.failure.failed_leg_id.as_deref().expect("the failed leg");
    let leg = req.snapshot.legs.iter().find(|l| l.leg_id == failed).expect("its snapshot");
    let mut route = route_to("127.0.0.1", CAROL_PORT);
    route.new_from = leg.local_uri.clone();
    route.new_to = leg.remote_uri.clone();
    route.features = req.snapshot.features.clone().expect("the call's features");
    CallTreatment::Route(route)
}

#[track_caller]
fn assert_launched(who: &str, invite: &SipRequest) {
    let lines = |name: &str| -> Vec<String> {
        invite.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(lines("X-Launch"), ["launch-1", "launch-2"], "{who}");
    assert!(lines("X-Gone").is_empty(), "{who}: the caller's line removed");
    assert_eq!(lines("X-Every"), ["call"], "{who}");
    assert!(lines("X-Caller").is_empty(), "{who}: no originator's set");
    assert_eq!(invite.from().display(), Some("Alice Example"), "{who}: the stated From");
}

#[tokio::test(start_paused = true)]
async fn a_failover_route_restating_the_first_routes_features_states_every_scope_again() {
    let s = B2buaScene::with_b2bua("stated-leg-sets-failover", |bob_port| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(first_route(bob_port)))
            .on_failure(restating)
            .build();
        B2buaSut::builder(Arc::new(engine))
    })
    .await;
    let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Gone", "caller")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut bob_uas = s.bob.receive("INVITE").await;
    let bob_invite = bob_uas.request().clone();
    bob_uas.respond(503, "Service Unavailable").await;
    s.bob.receive("ACK").await;

    let mut carol_uas = carol.receive("INVITE").await;
    let carol_invite = carol_uas.request().clone();
    carol_uas.respond(180, "Ringing").await;
    call.expect(180).await;
    carol_uas.respond(200, "OK").with_sdp(CAROL_ANSWER).await;
    call.expect(200).await;
    let _alice_dialog = call.ack().await;
    carol.receive("ACK").await;
    let mut carol_dialog = carol_uas.dialog();
    let mut bye = carol_dialog.bye().await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    let (b2bua, alice, carol_addr) = (s.b2bua.addr, s.alice.addr(), carol.addr());
    let report = s.finish().await;

    assert_launched("the first leg", &bob_invite);
    assert_launched("the failover leg", &carol_invite);
    assert_eq!(
        carol_invite.from().clone().without_tag(),
        bob_invite.from().clone().without_tag(),
        "the failover leg's From is the first leg's"
    );
    assert_eq!(carol_invite.to(), bob_invite.to(), "the failover leg's To is the first leg's");

    let to_carol = sent(&report, b2bua, carol_addr);
    assert_every_message_carries("toward the failover leg", &to_carol, "X-Every", &["call"]);
    assert_every_message_carries("toward the failover leg", &to_carol, "X-Caller", &[]);
    let to_alice = sent(&report, b2bua, alice);
    for (start, method) in [("SIP/2.0 180 ", "INVITE"), ("SIP/2.0 200 ", "INVITE"), ("BYE ", "BYE")]
    {
        assert!(holds(&to_alice, start, method), "the caller got {start}: {:?}", starts(&to_alice));
    }
    assert_every_message_carries("toward the originator", &to_alice, "X-Caller", &["caller"]);
    assert_every_message_carries("toward the originator", &to_alice, "X-Every", &[]);
}
