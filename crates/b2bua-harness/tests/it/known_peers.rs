//! Calls of a node whose peers are authenticated. A leg is with one peer: whoever
//! else learned its identifiers is no party to it (RFC 3261 §26.3.2.2), and what
//! is for it goes to that peer, wherever it connects from, or to nobody.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::config::B2buaConfig;
use b2bua::decision::test_adapter::{reject, route_to};
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, NewCallRequest, NewCallResponse, ScriptedDecisionEngine,
    SipDestination,
};
use b2bua_harness::{hangup, settle_until, B2buaSut};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Dialog, Harness, WaiverScope};
use sip_message::header::HeaderName;
use sip_message::Transport;
use sip_net::stream::{ByteStreams, PeerName, TrustZone};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::watch;

use crate::common::connected_caller::{header, invite, target_and_to, Caller, Sent};
use crate::common::spawn_lb_proxy;

mod failures;
mod forged;
mod refreshed_where_she_is;
mod shared_identity;
mod unheard_callee;

const NODE: &str = "192.0.2.10:5060";
const BOB: &str = "192.0.2.2:5060";
const ALICE: &str = "192.0.2.1:49152";
const MALLORY: &str = "192.0.2.7:49152";
const SOMEONE: &str = "sip:bob@192.0.2.10:5060";

/// How the node tells a peer from another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    /// Each proves its name.
    ByName,
    /// Over plain TCP, each address being of a trust zone of its own.
    ByZone,
}

const EITHER_WAY: [Told; 2] = [Told::ByName, Told::ByZone];

/// The zone of `address`, that of no other.
fn a_zone_each(address: IpAddr) -> TrustZone {
    TrustZone::new(&format!("zone-{}", address.to_string().replace(':', "-"))).expect("a name")
}

struct Scene {
    h: Harness,
    net: SimulatedSignalingNetwork,
    sut: B2buaSut,
    bob: Agent,
    alice: Caller,
    mallory: Caller,
}

/// What names a dialog of the node to the party it is with.
struct Names {
    target: String,
    to: String,
}

impl Names {
    fn sent<'a>(&'a self, method: &'a str, cseq: u32, branch: &'a str) -> Sent<'a> {
        Sent { method, target: &self.target, call: "up", to: &self.to, cseq, branch }
    }
}

async fn connect(net: &SimulatedSignalingNetwork, from: &str) -> Caller {
    let (from, node) = (from.parse().unwrap(), NODE.parse::<SocketAddr>().unwrap());
    Caller(net.streams().connect(from, node).await.expect("connects"))
}

impl Scene {
    async fn new(name: &str) -> Self {
        let decision = ScriptedDecisionEngine::builder()
            .fallback(|_| NewCallResponse::Route(route_to("192.0.2.2", 5060)));
        Self::with(name, decision.build(), |_| {}).await
    }

    /// [`new`](Self::new), its peers told apart as `told` says.
    async fn told(told: Told, name: &str) -> Self {
        let decision = ScriptedDecisionEngine::builder()
            .fallback(|_| NewCallResponse::Route(route_to("192.0.2.2", 5060)));
        Self::told_with(told, name, decision.build(), |_| {}).await
    }

    async fn with(
        name: &str,
        decision: impl CallDecisionEngine + 'static,
        tune: impl FnOnce(&mut B2buaConfig) + Send + 'static,
    ) -> Self {
        Self::told_with(Told::ByName, name, decision, tune).await
    }

    async fn told_with(
        told: Told,
        name: &str,
        decision: impl CallDecisionEngine + 'static,
        tune: impl FnOnce(&mut B2buaConfig) + Send + 'static,
    ) -> Self {
        let net = SimulatedSignalingNetwork::new(20);
        let name = format!("{name}-{told:?}").to_lowercase();
        let h = match told {
            Told::ByName => Harness::over_connections_of_known_peers(name, net.clone()),
            Told::ByZone => {
                Harness::over_connections_of_zones(name, net.clone(), Arc::new(a_zone_each), None)
            }
        };
        let bob = h.agent("bob", BOB).await;
        let sut = B2buaSut::builder(Arc::new(decision)).tune(tune).start(&h, "b2bua", NODE).await;
        h.name_connection("alice", ALICE.parse().unwrap());
        h.name_connection("mallory", MALLORY.parse().unwrap());
        let alice = connect(&net, ALICE).await;
        let mallory = connect(&net, MALLORY).await;
        Self { h, net, sut, bob, alice, mallory }
    }

    /// Alice and Bob in a call: what names her dialog, his, and his INVITE.
    async fn established(&mut self) -> (Names, Dialog) {
        self.alice.send(invite("up", SOMEONE, "1")).await;
        let mut ringing = self.bob.receive("INVITE").await;
        ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        let ok = self.alice.answered(200, "INVITE").await;
        let (target, to) = target_and_to(&ok);
        let hers = Names { target, to };
        self.alice.send(hers.sent("ACK", 1, "2")).await;
        self.bob.receive("ACK").await;
        (hers, ringing.dialog())
    }

    /// Mallory breaks `rules`, being no party to the call it writes in.
    fn mallory_breaks(&self, rules: &[&'static str]) {
        let why = "it writes in a call it is no party to, with the identifiers of others";
        for rule in rules {
            self.h.waive(WaiverScope::rule(*rule, why).on_party("mallory"));
        }
    }

    async fn hangs_up(&mut self, hers: &Names) {
        self.alice.send(hers.sent("BYE", 2, "bye")).await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
        self.alice.answered(200, "BYE").await;
    }

    /// How many requests and responses of peers no leg is with were ended.
    fn of_others(&self) -> (u64, u64) {
        let metrics = self.sut.metrics();
        (metrics.another_peer_requests_total(), metrics.another_peer_responses_total())
    }

    /// How many messages `peer` sent for what is another's.
    fn strays_of(&self, peer: &str) -> u64 {
        let peer = PeerName::new(peer).expect("a peer name");
        self.sut.metrics().traffic().of(Some(&peer)).strays()
    }

    async fn finish(self) {
        settle_until(|| self.sut.is_reaped()).await;
        self.sut.assert_fully_reaped();
        drop((self.alice, self.mallory));
        let _ = self.h.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn whoever_learned_the_identifiers_of_a_dialog_is_no_party_to_it() {
    for told in EITHER_WAY {
        whoever_learned_the_identifiers_of_a_dialog_is_no_party_to_it_told(told).await;
    }
}

async fn whoever_learned_the_identifiers_of_a_dialog_is_no_party_to_it_told(told: Told) {
    let mut s = Scene::told(told, "known-peers-no-party").await;
    s.mallory_breaks(&["cseq-in-dialog-order"]);
    let (hers, _his) = s.established().await;
    for (n, method) in ["BYE", "INVITE", "OPTIONS", "INFO", "UPDATE"].into_iter().enumerate() {
        s.mallory.send(hers.sent(method, 10, &format!("m{n}"))).await;
        s.mallory.answered(481, method).await;
        if method == "INVITE" {
            s.mallory.send(hers.sent("ACK", 10, &format!("m{n}"))).await;
        }
    }
    s.mallory.send(hers.sent("ACK", 10, "ack")).await;
    assert_eq!(s.mallory.heard().await, Vec::<String>::new());
    assert_eq!(s.of_others(), (6, 0));
    if told == Told::ByName {
        assert_eq!(s.strays_of("box7"), 6);
    }
    assert_eq!(s.alice.heard().await, Vec::<String>::new());
    assert!(s.bob.take_queued().await.is_none(), "nothing of it was relayed");
    s.hangs_up(&hers).await;
    s.finish().await;
}

/// The callee's dialog is no less its own: its identifiers in the hands of a third
/// party, or of the caller, do nothing.
#[tokio::test(start_paused = true)]
async fn the_callees_dialog_is_the_callees_alone() {
    for told in EITHER_WAY {
        the_callees_dialog_is_the_callees_alone_told(told).await;
    }
}

async fn the_callees_dialog_is_the_callees_alone_told(told: Told) {
    let mut s = Scene::told(told, "known-peers-callee").await;
    s.alice.send(invite("up", SOMEONE, "1")).await;
    let mut ringing = s.bob.receive("INVITE").await;
    let his = {
        let invite = ringing.request();
        let stated = |name: HeaderName| invite.raw_text(name).next().expect("stated").to_string();
        let contact = stated(HeaderName::Contact);
        let target = contact.trim_start_matches('<').split('>').next().unwrap().to_string();
        let (from, call_id) = (stated(HeaderName::From), invite.call_id().as_str().to_string());
        move |to: &str, cseq: u32, branch: &str| {
            format!(
                "BYE {target} SIP/2.0\r\n\
                 Via: SIP/2.0/TCP 192.0.2.2:5060;branch=z9hG4bK-{branch}\r\n\
                 Max-Forwards: 70\r\nFrom: {to}\r\nTo: {from}\r\nCall-ID: {call_id}\r\n\
                 CSeq: {cseq} BYE\r\nContent-Length: 0\r\n\r\n"
            )
        }
    };
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = s.alice.answered(200, "INVITE").await;
    let (target, to) = target_and_to(&ok);
    let hers = Names { target, to };
    s.alice.send(hers.sent("ACK", 1, "2")).await;
    s.bob.receive("ACK").await;
    let tag = ringing.dialog().local_tag().to_string();
    let from = format!("<sip:bob@192.0.2.10>;tag={tag}");

    s.mallory.write(&his(&from, 40, "theirs")).await;
    s.mallory.answered(481, "BYE").await;
    s.alice.write(&his(&from, 41, "hers")).await;
    s.alice.answered(481, "BYE").await;
    assert_eq!(s.of_others(), (2, 0));
    s.hangs_up(&hers).await;
    s.finish().await;
}

/// A response no transaction asked for ends or answers nothing of the callee's.
#[tokio::test(start_paused = true)]
async fn an_answer_of_another_peer_answers_nothing() {
    for told in EITHER_WAY {
        an_answer_of_another_peer_answers_nothing_told(told).await;
    }
}

async fn an_answer_of_another_peer_answers_nothing_told(told: Told) {
    let mut s = Scene::told(told, "known-peers-answer").await;
    s.mallory_breaks(&["response-echoes-request-via", "unacked-2xx-not-cleared"]);
    s.alice.send(invite("up", SOMEONE, "1")).await;
    let mut ringing = s.bob.receive("INVITE").await;
    if told == Told::ByZone {
        ringing.respond(180, "Ringing").await;
        s.alice.answered(180, "INVITE").await;
    }
    let answer = |branch: Option<&str>| {
        let invite = ringing.request();
        let stated = |name: HeaderName| invite.raw_text(name).next().expect("stated").to_string();
        let via = stated(HeaderName::Via);
        let via = match branch {
            Some(branch) => format!("SIP/2.0/TCP {NODE};branch=z9hG4bK-{branch}"),
            None => via,
        };
        let (from, to) = (stated(HeaderName::From), stated(HeaderName::To));
        let call_id = invite.call_id().as_str();
        format!(
            "SIP/2.0 200 OK\r\nVia: {via}\r\nFrom: {from}\r\nTo: {to};tag=mallory\r\n\
             Call-ID: {call_id}\r\nCSeq: {} INVITE\r\nContact: <sip:m@192.0.2.7>\r\n\
             Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{ANSWER_SDP}",
            invite.cseq().seq(),
            ANSWER_SDP.len()
        )
    };
    let (known, unknown) = (answer(None), answer(Some("invented")));
    s.mallory.write(&known).await;
    s.mallory.write(&unknown).await;
    assert_eq!(s.mallory.heard().await, Vec::<String>::new(), "not even an ACK");
    assert_eq!(s.alice.heard().await, Vec::<String>::new());
    let found = u64::from(told == Told::ByZone);
    assert_eq!(s.of_others(), (0, found), "the layer dropped one, the other is of no call of its");

    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = s.alice.answered(200, "INVITE").await;
    let (target, to) = target_and_to(&ok);
    let hers = Names { target, to };
    s.alice.send(hers.sent("ACK", 1, "2")).await;
    s.bob.receive("ACK").await;
    s.hangs_up(&hers).await;
    s.finish().await;
}

/// She comes back from another port, as behind a NAT: her call is where she is.
#[tokio::test(start_paused = true)]
async fn a_caller_that_reconnects_carries_her_call_on() {
    let mut s = Scene::new("known-peers-reconnects").await;
    let why = "she can be reached on the connection she opened alone, wherever her Contact says";
    s.h.waive(WaiverScope::rule("mid-dialog-wire-destination", why).on_party("b2bua"));
    let (hers, mut his) = s.established().await;
    drop(std::mem::replace(&mut s.alice, connect(&s.net, "192.0.2.1:49200").await));
    s.h.advance(Duration::from_millis(400)).await;

    s.alice.send(hers.sent("OPTIONS", 2, "10")).await;
    s.bob.receive("OPTIONS").await.respond(200, "OK").await;
    s.alice.answered(200, "OPTIONS").await;

    let mut bye = his.bye().await;
    let heard = s.alice.heard().await;
    assert!(heard.len() == 1 && heard[0].starts_with("BYE "), "{heard:#?}");
    s.alice.write(&ok_to(&heard[0])).await;
    bye.expect(200).await;
    assert_eq!(s.mallory.heard().await, Vec::<String>::new());
    s.finish().await;
}

/// The 200 to `request`.
fn ok_to(request: &str) -> String {
    let kept = |line: &&str| {
        ["Via:", "From:", "To:", "Call-ID:", "CSeq:"].iter().any(|name| line.starts_with(name))
    };
    let lines: Vec<&str> = request.lines().filter(kept).collect();
    format!("SIP/2.0 200 OK\r\n{}\r\nContent-Length: 0\r\n\r\n", lines.join("\r\n"))
}

/// Her Contact names the address another peer connects from: what is for her still
/// goes to her, and that peer hears nothing of her call.
#[tokio::test(start_paused = true)]
async fn a_contact_at_the_address_of_another_peer_leads_nothing_to_it() {
    let mut s = Scene::new("known-peers-contact").await;
    let why = "what is for a peer goes to it alone, wherever its Contact says";
    s.h.waive(WaiverScope::rule("mid-dialog-wire-destination", why).on_party("b2bua"));
    let claimed = |text: String| {
        let hers = text.replace("<sip:alice@192.0.2.1:5060;", &format!("<sip:alice@{MALLORY};"));
        assert_ne!(hers, text, "a Contact to change");
        hers
    };
    s.alice.write(&claimed(invite("up", SOMEONE, "1").text())).await;
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = s.alice.answered(200, "INVITE").await;
    let (target, to) = target_and_to(&ok);
    let hers = Names { target, to };
    s.alice.send(hers.sent("ACK", 1, "2")).await;
    s.bob.receive("ACK").await;

    let mut his = ringing.dialog();
    let mut bye = his.bye().await;
    let heard = s.alice.heard().await;
    assert!(heard.len() == 1 && heard[0].starts_with("BYE "), "{heard:#?}");
    s.alice.write(&ok_to(&heard[0])).await;
    bye.expect(200).await;
    assert_eq!(s.mallory.heard().await, Vec::<String>::new());
    s.finish().await;
}

/// With her gone, what is for her goes to nobody else, and the callee's BYE ends
/// the call at once.
#[tokio::test(start_paused = true)]
async fn what_is_for_a_caller_that_left_goes_to_no_other_peer() {
    let mut s = Scene::new("known-peers-left").await;
    let (_hers, mut his) = s.established().await;
    s.net.streams().reset(ALICE.parse().unwrap(), NODE.parse().unwrap());
    s.h.advance(Duration::from_millis(400)).await;
    assert!(!s.sut.is_reaped(), "a lost connection ends no call");
    let mut bye = his.bye().await;
    bye.expect(200).await;
    s.h.advance(Duration::from_millis(400)).await;
    assert!(s.sut.is_reaped(), "no timer is waited for");
    assert_eq!(s.mallory.heard().await, Vec::<String>::new());
    s.finish().await;
}

/// Nobody hangs up: the node's own probe finds her gone and ends the call.
#[tokio::test(start_paused = true)]
async fn the_probe_of_a_caller_that_left_ends_the_call() {
    let mut s = Scene::new("known-peers-probe").await;
    let (_hers, _his) = s.established().await;
    s.net.streams().reset(ALICE.parse().unwrap(), NODE.parse().unwrap());
    s.h.advance(Duration::from_secs(31)).await;
    s.bob.receive("OPTIONS").await.respond(200, "OK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(s.mallory.heard().await, Vec::<String>::new());
    s.finish().await;
}

/// Two calls hold every turn a new call may take, so hers waits, unborn, when
/// mallory cancels an INVITE of its own on her call's identity.
#[tokio::test(start_paused = true)]
async fn a_call_that_waits_for_its_turn_is_cancelled_by_its_caller_alone() {
    let (release, released) = watch::channel(false);
    let mut s = Scene::with("known-peers-unborn", Held { released }, |c| {
        c.event_dispatch_concurrency = 4;
        c.new_call_permit_share_percent = 50;
        c.call_control_timeout_ms = 60_000;
    })
    .await;
    s.mallory_breaks(&["cseq-in-dialog-order", "cancel-after-1xx", "unacked-invite-non-2xx-final"]);
    let mut holders = Vec::new();
    for (n, call) in [(3, "first"), (4, "second")] {
        let mut holder = connect(&s.net, &format!("192.0.2.{n}:49152")).await;
        holder.send(invite(call, "sip:nobody@192.0.2.10:5060", "1")).await;
        holders.push((holder, call));
    }
    s.h.advance(Duration::from_millis(300)).await;
    s.alice.send(invite("up", SOMEONE, "1")).await;
    s.h.advance(Duration::from_millis(100)).await;
    assert_eq!(s.sut.metrics().new_call_share_waits_total(), 1, "her call waits");
    let sent = |method| Sent { method, ..invite("up", SOMEONE, "m1") }.text();
    s.mallory.write(&[sent("INVITE"), sent("CANCEL")].concat()).await;
    let answers = s.mallory.heard().await;
    assert!(answers.iter().any(|a| a.starts_with("SIP/2.0 487 ")), "{answers:#?}");

    release.send_replace(true);
    for (holder, call) in &mut holders {
        let refused = holder.answered(404, "INVITE").await;
        let to = header(&refused, "To");
        let nobody = "sip:nobody@192.0.2.10:5060";
        holder.send(Sent { method: "ACK", to: &to, ..invite(call, nobody, "1") }).await;
    }
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = s.alice.answered(200, "INVITE").await;
    let (target, to) = target_and_to(&ok);
    let hers = Names { target, to };
    s.alice.send(hers.sent("ACK", 1, "2")).await;
    s.bob.receive("ACK").await;
    s.hangs_up(&hers).await;
    drop(holders);
    s.finish().await;
}

/// Her call waits for its routing decision when mallory cancels an INVITE of its own
/// on her call's identity: the decision still routes her call.
#[tokio::test(start_paused = true)]
async fn a_call_that_waits_for_its_decision_is_cancelled_by_its_caller_alone() {
    let (release, released) = watch::channel(false);
    let mut s = Scene::with("known-peers-undecided", Held { released }, |c| {
        c.call_control_timeout_ms = 60_000;
    })
    .await;
    s.mallory_breaks(&["cseq-in-dialog-order", "cancel-after-1xx", "unacked-invite-non-2xx-final"]);
    s.alice.send(invite("up", SOMEONE, "1")).await;
    s.h.advance(Duration::from_millis(100)).await;
    let sent = |method| Sent { method, ..invite("up", SOMEONE, "m1") }.text();
    s.mallory.write(&[sent("INVITE"), sent("CANCEL")].concat()).await;
    assert!(!s.mallory.heard().await.is_empty(), "answered");
    release.send_replace(true);
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = s.alice.answered(200, "INVITE").await;
    let (target, to) = target_and_to(&ok);
    let hers = Names { target, to };
    s.alice.send(hers.sent("ACK", 1, "2")).await;
    s.bob.receive("ACK").await;
    s.hangs_up(&hers).await;
    s.finish().await;
}

/// Answers nothing before it is released: then `nobody` is refused and every
/// other call is Bob's.
struct Held {
    released: watch::Receiver<bool>,
}

#[async_trait]
impl CallDecisionEngine for Held {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        let _ = self.released.clone().wait_for(|released| *released).await;
        Ok(if req.ruri.contains("nobody") {
            reject(404, "Not Found")
        } else {
            NewCallResponse::Route(route_to("192.0.2.2", 5060))
        })
    }

    async fn call_failure(
        &self,
        _req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        Err(CallDecisionError::Unavailable("asked of no call here".into()))
    }

    async fn call_refer(
        &self,
        _req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        Err(CallDecisionError::Unavailable("asked of no call here".into()))
    }
}

/// Every request goes out through a proxy: each leg is with the proxy, not with
/// whoever is at the address the route names.
#[tokio::test(start_paused = true)]
async fn a_leg_dialled_through_a_proxy_is_with_the_proxy() {
    let net = SimulatedSignalingNetwork::new(1);
    let h = Harness::over_connections_of_known_peers("known-peers-proxied", net);
    let carol = h.agent("carol", "192.0.2.3:5060").await;
    let bob = h.agent("bob", BOB).await;
    let proxy = spawn_lb_proxy(&h, "192.0.2.20:5060", "w0", NODE.parse().unwrap()).await;
    let sut = B2buaSut::route_all_to("192.0.2.2", 5060).behind_proxy("192.0.2.20", 5060);
    let sut = sut.start(&h, "b2bua", NODE).await;
    let mut call = carol.invite(&bob).with_sdp(OFFER_SDP).through(proxy.addr()).send().await;
    let mut ringing = bob.receive("INVITE").await;
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    call.ack().await;
    bob.receive("ACK").await;
    hangup(&mut ringing.dialog(), &carol).await;
    assert_eq!(sut.metrics().another_peer_requests_total(), 0);
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    let _ = h.finish().await;
}

/// One leg over UDP, whose peer nobody authenticates, and one with a known peer:
/// each is judged as its home judges, and the call is any other.
#[tokio::test(start_paused = true)]
async fn a_leg_over_udp_and_a_leg_with_a_known_peer_make_one_call() {
    const KNOWN: &str = "192.0.2.10:5070";
    let net = SimulatedSignalingNetwork::new(20);
    let at = [KNOWN, BOB];
    let h = Harness::over_connections_of_known_peers_at("known-peers-mixed", net.clone(), &at);
    let carol = h.agent("carol", "192.0.2.3:5060").await;
    let bob = h.agent("bob", BOB).await;
    let decision = ScriptedDecisionEngine::builder().fallback(|_| {
        let mut route = route_to("192.0.2.2", 5060);
        route.destination = SipDestination::new("192.0.2.2", 5060).over(Transport::Tls);
        NewCallResponse::Route(route)
    });
    let sut = B2buaSut::builder(Arc::new(decision.build())).first_home("udp");
    let sut = sut.with_home("known", KNOWN).start(&h, "b2bua", NODE).await;
    let through = NODE.parse().unwrap();
    let mut call = carol.invite(&bob).with_sdp(OFFER_SDP).through(through).send().await;
    let mut ringing = bob.receive("INVITE").await;
    let (call_id, from) = {
        let invite = ringing.request();
        let from = invite.raw_text(HeaderName::From).next().expect("a From").to_string();
        (invite.call_id().as_str().to_string(), from)
    };
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    let tag = ringing.dialog().local_tag().to_string();
    let mut mallory = Caller(
        net.streams().connect(MALLORY.parse().unwrap(), KNOWN.parse().unwrap()).await.unwrap(),
    );
    let bye = format!(
        "BYE sip:b2bua@{KNOWN} SIP/2.0\r\n\
         Via: SIP/2.0/TCP 192.0.2.2:5060;branch=z9hG4bK-theirs\r\n\
         Max-Forwards: 70\r\nFrom: <sip:bob@192.0.2.10>;tag={tag}\r\nTo: {from}\r\n\
         Call-ID: {call_id}\r\nCSeq: 40 BYE\r\nContent-Length: 0\r\n\r\n"
    );
    mallory.write(&bye).await;
    mallory.answered(481, "BYE").await;

    hangup(&mut dialog, &bob).await;
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    drop(mallory);
    let _ = h.finish().await;
}
