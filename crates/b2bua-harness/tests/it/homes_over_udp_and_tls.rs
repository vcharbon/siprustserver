//! A node of one home over UDP and one over TLS, each connection there proving
//! a certificate: a call each way between a party of each home, on the
//! simulated network and on real sockets.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{hangup, settle_until, B2buaSut};
use layer_harness::TransportKind;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Harness};
use sip_clock::Clock;
use sip_message::header::HeaderName;
use sip_net::stream::{PeerName, Securing};
use sip_net::RealSignalingNetwork;
use sip_net_testkit::{SecuringAt, SimulatedSignalingNetwork, StreamBinds};
use sip_tls::{Authority, Destination, NamedPeers, OwnCertificate, PeerEntry, Tls, TlsSettings};
use sip_tls_testkit::{Holder, TestAuthority, DAY, NOW};

const NODE_NAME: &str = "node.example.com";
const TRUNK_NAME: &str = "trunk.example.net";

/// Where the node's two homes and the party of each are.
#[derive(Clone, Copy)]
struct Places {
    inside: SocketAddr,
    trunks: SocketAddr,
    alice: SocketAddr,
    trunk: SocketAddr,
}

/// TLS for the party at `own`, the node or the trunk, each to dial the other,
/// all of it read from PEM and dated around `now`, in seconds since 1970.
fn tls_of(own: SocketAddr, at: Places, authority: &TestAuthority, now: i64) -> Tls {
    let node = (at.trunks, NODE_NAME);
    let trunk = (at.trunk, TRUNK_NAME);
    let (own_name, other) = if own == at.trunks { (NODE_NAME, trunk) } else { (TRUNK_NAME, node) };
    let holder = Holder { dates: (now - DAY, now + DAY), ..Holder::of(&[own_name]) };
    let issued = authority.issue(&holder);
    let certificate =
        OwnCertificate::from_pem(issued.chain_pem().as_bytes(), issued.key_pem().as_bytes());
    let trusted =
        Authority::from_pem("run", authority.certificate_pem().as_bytes()).expect("reads");
    let destination = Destination {
        place: other.0.into(),
        server_name: other.1.to_string(),
        peer: PeerName::new(other.1).expect("a name"),
        authorities: vec![trusted.clone()],
        own: None,
        stay_connected: false,
    };
    let entry = PeerEntry { pattern: other.1.into(), authority: None, peer: None };
    let settings = TlsSettings {
        destinations: vec![destination],
        ..TlsSettings::new(
            certificate.expect("reads"),
            vec![own_name.to_string()],
            vec![trusted],
            Arc::new(NamedPeers::new(vec![entry])),
        )
    };
    Tls::new(&settings, Clock::test_at(now * 1_000)).expect("serves")
}

/// What secures the node's home over TLS and the trunk at `now`, under one
/// authority whose own dates nobody reads: it is trusted as stated (RFC 5280
/// §6.1.1).
fn securing(at: Places, now: i64) -> SecuringAt {
    let authority = TestAuthority::new("run");
    SecuringAt::new(move |own| Arc::new(tls_of(own, at, &authority, now)) as Arc<dyn Securing>)
}

/// `caller` calls `callee` through the node at `through`, is answered and
/// hangs up. The callee's INVITE states `via` and the caller's 200 a Contact of
/// `through`.
async fn a_call(caller: &Agent, through: SocketAddr, callee: &Agent, via: &str) {
    let mut call = caller.invite(callee).with_sdp(OFFER_SDP).through(through).send().await;
    let mut invite = callee.receive("INVITE").await;
    assert_eq!(invite.request().top_via().transport(), via);
    invite.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = call.expect(200).await;
    let contact = ok.raw_text(HeaderName::Contact).next().expect("a Contact").to_string();
    assert!(contact.contains(&format!("@{through}")), "{contact}");
    let mut dialog = call.ack().await;
    callee.receive("ACK").await;
    hangup(&mut dialog, callee).await;
}

/// A call each way between Alice, over UDP, and the trunk, over TLS, on `h`.
async fn a_call_each_way(h: Harness, at: Places) {
    let alice = h.agent("alice", &at.alice.to_string()).await;
    let trunk = h.agent("trunk", &at.trunk.to_string()).await;
    let decision = ScriptedDecisionEngine::builder().fallback(move |call| {
        let called = |party: SocketAddr| call.ruri.contains(&party.to_string());
        let (to, home) = if called(at.trunk) { (at.trunk, "trunks") } else { (at.alice, "inside") };
        let mut route = route_to(&to.ip().to_string(), to.port());
        route.destination = route.destination.on_home(home);
        if home == "trunks" {
            route.destination = route.destination.to_peer(TRUNK_NAME);
        }
        NewCallResponse::Route(route)
    });
    let sut = B2buaSut::builder(Arc::new(decision.build()))
        .first_home("inside")
        .with_home("trunks", &at.trunks.to_string());
    let sut = sut.start(&h, "b2bua", &at.inside.to_string()).await;

    a_call(&alice, at.inside, &trunk, "TLS").await;
    a_call(&trunk, at.trunks, &alice, "UDP").await;

    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    let _ = h.finish().await;
}

fn at(addr: &str) -> SocketAddr {
    addr.parse().expect("an address")
}

#[tokio::test(start_paused = true)]
async fn a_node_calls_between_udp_and_proven_connections() {
    let places = Places {
        inside: at("192.0.2.10:5060"),
        trunks: at("198.51.100.10:5061"),
        alice: at("192.0.2.1:5060"),
        trunk: at("198.51.100.1:5061"),
    };
    let secured = [places.trunks, places.trunk].map(|addr| addr.to_string());
    let secured = secured.each_ref().map(String::as_str);
    let net = SimulatedSignalingNetwork::new(20);
    let name = "homes-over-udp-and-tls";
    let past_the_authoritys_dates = NOW + 90 * DAY;
    let securing = securing(places, past_the_authoritys_dates);
    let h = Harness::over_connections_secured_by_at(name, net, securing, &secured);
    a_call_each_way(h, places).await;
}

/// A port of `ip` nothing is bound to.
fn free(ip: &str) -> SocketAddr {
    let bound = std::net::TcpListener::bind((ip, 0)).expect("binds");
    bound.local_addr().expect("bound")
}

#[tokio::test]
async fn a_node_calls_between_udp_and_proven_connections_on_real_sockets() {
    let places = Places {
        inside: free("127.0.0.110"),
        trunks: free("127.0.0.111"),
        alice: free("127.0.0.112"),
        trunk: free("127.0.0.113"),
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("past 1970").as_secs();
    let now = i64::try_from(now).expect("a date");
    let streams = StreamBinds::at([places.trunks, places.trunk]).secured(securing(places, now));
    let h = Harness::with_network_and_streams(
        "homes-over-udp-and-tls-real",
        Arc::new(RealSignalingNetwork::new()),
        streams,
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(5),
    );
    a_call_each_way(h, places).await;
}
