//! One connection that its peer keeps full, in front of a node slowed at its
//! transaction layer or at its router: the peer's own new calls are refused once
//! they waited unread, and a caller on another connection to the same home, or
//! on the node's UDP home, is served (ADR-0085 §5).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaSut, InboundPace, Pace, RouterPace};
use scenario_harness::callflow::{hangup, ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, ClientInvite, Harness, WaiverScope};
use sip_net::stream::ByteStreams;
use sip_net::SignalingNetwork;
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TCP: &str = "192.0.2.10:5070";
const UDP: &str = "192.0.2.10:5060";
const BUSY: &str = "198.51.100.9:49152";
const CAROL: &str = "192.0.2.3:5060";
const NODE: &str = "w0";
const MS: Duration = Duration::from_millis(1);

/// The `n`th request of the busy peer: a new call, or an INFO in a dialog the
/// node does not hold, whose Request-URI carries `params`.
fn request(n: usize, new_call: bool, params: &str) -> String {
    let (method, to_tag, contact) = if new_call {
        ("INVITE", "", format!("Contact: <sip:busy@{BUSY};transport=tcp>\r\n"))
    } else {
        ("INFO", ";tag=x", String::new())
    };
    format!(
        "{method} sip:x@{TCP}{params} SIP/2.0\r\nVia: SIP/2.0/TCP {BUSY};branch=z9hG4bK-b{n}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:busy@{BUSY}>;tag=b{n}\r\nTo: <sip:x@{TCP}>{to_tag}\r\n\
         {contact}Call-ID: busy-{n}\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
    )
}

struct Scene {
    h: Harness,
    net: SimulatedSignalingNetwork,
    alice: Agent,
    carol: Agent,
    bob: Agent,
    inbound: InboundPace,
    router: Arc<RouterPace>,
    sut: B2buaSut,
    /// What the node sent the busy peer.
    heard: Arc<Mutex<Vec<u8>>>,
}

impl Scene {
    /// The node, its callers, and the busy peer, not yet connected.
    async fn new(name: &str) -> Self {
        let net = SimulatedSignalingNetwork::new(5);
        let h = Harness::over_connections_at(name, net.clone(), &[TCP, CAROL]);
        let alice = h.agent("alice", "192.0.2.1:5060").await;
        let bob = h.agent("bob", "192.0.2.2:5060").await;
        let carol = h.agent("carol", CAROL).await;
        let (inbound, router) = (InboundPace::new(), RouterPace::new());
        let sut = B2buaSut::route_all_to("192.0.2.2", 5060)
            .inbound_pace(inbound.clone())
            .turn_probe(TurnProbes::new(router.clone()))
            .first_home("tcp")
            .with_home("udp", UDP);
        let sut = sut.start(&h, "b2bua", TCP).await;
        h.name_connection("busy", BUSY.parse().unwrap());
        Self { h, net, alice, carol, bob, inbound, router, sut, heard: Arc::default() }
    }

    /// The busy peer connects and writes `flood` whole.
    async fn flooded(&self, flood: String) {
        let (from, node) = (BUSY.parse().unwrap(), TCP.parse().unwrap());
        let busy = self.net.streams().connect(from, node).await.expect("connects");
        let (mut answers, mut requests) = tokio::io::split(busy);
        let hearing = self.heard.clone();
        tokio::spawn(async move {
            let mut piece = [0u8; 65_536];
            while let Ok(read @ 1..) = answers.read(&mut piece).await {
                hearing.lock().unwrap().extend_from_slice(&piece[..read]);
            }
        });
        tokio::spawn(async move {
            requests.write_all(flood.as_bytes()).await.expect("writes");
            std::future::pending::<()>().await;
        });
        self.h.advance(1_000 * MS).await;
    }

    async fn invited(&self, caller: &Agent, home: &str) -> ClientInvite {
        let through: SocketAddr = home.parse().unwrap();
        caller.invite(&self.bob).with_sdp(OFFER_SDP).through(through).send().await
    }

    /// Bob answers `call`, and its caller ends it.
    async fn served(&self, mut call: ClientInvite) {
        self.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        self.bob.receive("ACK").await;
        self.h.advance(200 * MS).await;
        hangup(&mut dialog, &self.bob).await;
    }

    /// Callers on UDP and on another connection are served, while the busy one is
    /// answered too and has yet more to read.
    async fn others_are_served(&self) {
        let before = self.answers("481 ");
        for (caller, home) in [(&self.alice, UDP), (&self.carol, TCP), (&self.alice, UDP)] {
            self.served(self.invited(caller, home).await).await;
        }
        assert!(self.answers("481 ") > before + 50, "the busy peer is served its share");
        self.busy_is_behind();
    }

    /// How many answers of `status` the busy peer has.
    fn answers(&self, status: &str) -> usize {
        let heard = String::from_utf8(self.heard.lock().unwrap().clone()).expect("text");
        heard.split("SIP/2.0 ").filter(|answer| answer.starts_with(status)).count()
    }

    fn busy_is_behind(&self) {
        let counted = self.net.stream_counters();
        let node: SocketAddr = TCP.parse().unwrap();
        let (_, home) = counted.iter().find(|(at, _)| *at == node).expect("the TCP home");
        assert_eq!(home.unread, 1, "the busy connection is still behind");
    }

    fn gate_refuses(&self) -> bool {
        let text = self.sut.readiness().prometheus_text();
        text.lines().any(|line| line == "b2bua_event_queue_refusing 1")
    }

    async fn finish(self) {
        settle_until(|| self.sut.is_reaped()).await;
        self.sut.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// Each message costs the transaction layer 5 ms. The busy peer offers a new
/// call every tenth message once it has long been behind.
#[tokio::test(start_paused = true)]
async fn a_busy_connection_refuses_its_own_new_calls_and_no_other_callers() {
    let s = Scene::new("busy-connection").await;
    let why = "a peer that only floods reads its answers and acknowledges none";
    s.h.waive(WaiverScope::rule("unacked-invite-non-2xx-final", why).on_party("busy"));
    s.inbound.set(5 * MS);
    s.flooded((0..600).map(|n| request(n, n >= 120 && n % 10 == 9, "")).collect()).await;
    s.others_are_served().await;

    s.h.advance(3_000 * MS).await;
    assert_eq!(s.answers("503 "), 48, "each of its own new calls is refused");
    assert_eq!(s.answers("481 "), 552);
    s.finish().await;
}

/// Each event costs the router 2 ms, and the busy peer's messages all name a
/// call, so they take the event queue: one connection fills neither the part
/// connections have there nor the time an event waits.
#[tokio::test(start_paused = true)]
async fn a_busy_connection_in_front_of_a_slow_router_refuses_no_other_caller() {
    let s = Scene::new("busy-connection-slow-router").await;
    s.router.set(NODE, Pace::PerTurn(2 * MS));
    s.flooded((0..3_000).map(|n| request(n, false, ";callRef=zz")).collect()).await;
    s.others_are_served().await;
    assert!(!s.gate_refuses());
    s.router.set(NODE, Pace::Free);
    s.h.advance(3_000 * MS).await;
    s.finish().await;
}

/// The router stops for 600 ms and the gate refuses. Once the hold passed, the node
/// accepts again though the busy connection never was read to its end.
#[tokio::test(start_paused = true)]
async fn a_busy_connection_never_holds_the_gate_shut_after_a_pause() {
    let s = Scene::new("busy-connection-pause").await;
    s.inbound.set(5 * MS);
    s.flooded((0..3_000).map(|n| request(n, false, "")).collect()).await;
    s.router.set(NODE, Pace::Frozen);
    let mut waiting = [s.invited(&s.alice, UDP).await, s.invited(&s.carol, TCP).await];
    s.h.advance(600 * MS).await;
    s.router.set(NODE, Pace::Free);
    for call in &mut waiting {
        call.expect(503).await;
    }
    assert!(s.gate_refuses(), "the pause tripped the gate");
    s.h.advance(4_000 * MS).await;
    assert!(!s.gate_refuses(), "open again once the hold passed");
    s.others_are_served().await;
    s.inbound.set(Duration::ZERO);
    s.h.advance(1_000 * MS).await;
    s.finish().await;
}
