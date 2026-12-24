//! Calls over TLS to a peer configured by its domain (RFC 3263): its servers are those
//! the domain states, each proves the domain configured, and one that is out leaves
//! the call to the next.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{hangup, settle_until, B2buaSut};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Harness, WaiverScope};
use sip_clock::Clock;
use sip_net::stream::{PeerName, Securing};
use sip_net_testkit::{Dial, SecuringAt, SimulatedSignalingNetwork};
use sip_tls::{
    Authority, Destination, NamedPeers, OwnCertificate, PeerEntry, Place, Tls, TlsSettings,
};
use sip_tls_testkit::{Holder, MemoryNames, TestAuthority, NOW};

const NODE: &str = "192.0.2.10:5060";
const ALICE: &str = "192.0.2.5:5060";
const FIRST: &str = "192.0.2.2:5060";
const SECOND: &str = "192.0.2.3:5060";
const DOMAIN: &str = "trunk.example.com";

/// The domain each party proves. The two servers of the trunk prove the one.
fn domain_of(party: SocketAddr) -> &'static str {
    match party.to_string().as_str() {
        NODE => "node.example.com",
        ALICE => "alice.example.com",
        FIRST | SECOND => DOMAIN,
        other => panic!("{other} is no party"),
    }
}

fn trusted(authority: &TestAuthority) -> Authority {
    Authority::new("run", vec![authority.certificate()]).expect("reads")
}

fn to(authority: &TestAuthority, place: Place, domain: &str) -> Destination {
    Destination {
        place,
        server_name: domain.to_string(),
        peer: PeerName::new(domain).expect("a name"),
        authorities: vec![trusted(authority)],
        own: None,
        stay_connected: false,
    }
}

/// TLS for `party`: the trunk is known to the node by its domain alone, and the node
/// to every other by its address.
fn tls_of(party: SocketAddr, authority: &TestAuthority, names: &Arc<MemoryNames>) -> Tls {
    let domain = domain_of(party);
    let issued = authority.issue(&Holder::of(&[domain]));
    let entry = PeerEntry { pattern: "*.example.com".into(), authority: None, peer: None };
    let destination = if party.to_string() == NODE {
        to(authority, Place::Name { host: DOMAIN.into(), port: None }, DOMAIN)
    } else {
        let node: SocketAddr = NODE.parse().unwrap();
        to(authority, node.into(), domain_of(node))
    };
    let settings = TlsSettings {
        destinations: vec![destination],
        names: Some(names.clone()),
        ..TlsSettings::new(
            OwnCertificate::new(issued.chain, issued.key),
            vec![domain.to_string()],
            vec![trusted(authority)],
            Arc::new(NamedPeers::new(vec![entry])),
        )
    };
    Tls::new(&settings, Clock::test_at(NOW * 1_000)).expect("serves")
}

struct Scene {
    h: Harness,
    net: SimulatedSignalingNetwork,
    sut: B2buaSut,
    alice: Agent,
    first: Agent,
    second: Agent,
}

impl Scene {
    async fn new(name: &str, names: Arc<MemoryNames>) -> Self {
        let net = SimulatedSignalingNetwork::new(20);
        let authority = TestAuthority::new("run");
        let securing = SecuringAt::new(move |party| {
            Arc::new(tls_of(party, &authority, &names)) as Arc<dyn Securing>
        });
        let h = Harness::over_connections_secured_by(name, net.clone(), securing);
        let (alice, first) = (h.agent("alice", ALICE).await, h.agent("first", FIRST).await);
        let second = h.agent("second", SECOND).await;
        let decision = ScriptedDecisionEngine::builder().fallback(|_| {
            let mut route = route_to(DOMAIN, 5060);
            route.destination = route.destination.to_peer(DOMAIN);
            NewCallResponse::Route(route)
        });
        let sut = B2buaSut::builder(Arc::new(decision.build())).start(&h, "b2bua", NODE).await;
        h.advance(Duration::from_millis(100)).await;
        let why = "what is for a peer goes to it alone, wherever its Contact says (ADR-0087)";
        h.waive(
            WaiverScope::rule("mid-dialog-wire-destination", why).on_party("b2bua").conditional(),
        );
        Self { h, net, sut, alice, first, second }
    }

    /// A call of Alice's that `server` answers and she ends.
    async fn is_served_by(&self, server: &Agent) {
        let node = NODE.parse().unwrap();
        let mut call = self.alice.invite(server).with_sdp(OFFER_SDP).through(node).send().await;
        let mut ringing = server.receive("INVITE").await;
        ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        call.expect(200).await;
        let mut hers = call.ack().await;
        server.receive("ACK").await;
        hangup(&mut hers, server).await;
    }

    async fn finish(self) {
        settle_until(|| self.sut.is_reaped()).await;
        self.sut.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

fn two_servers() -> Arc<MemoryNames> {
    let names = MemoryNames::default();
    names.serve(DOMAIN, &[(1, 0, 5060, "a.example.net"), (2, 0, 5060, "b.example.net")]);
    names.point("a.example.net", &["192.0.2.2"]);
    names.point("b.example.net", &["192.0.2.3"]);
    Arc::new(names)
}

#[tokio::test(start_paused = true)]
async fn a_call_goes_to_the_first_server_of_the_domain() {
    let s = Scene::new("dialled-by-domain", two_servers()).await;
    s.is_served_by(&s.first).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_server_that_is_out_leaves_the_call_to_the_next() {
    for (dial, nth) in [(Dial::Refused, "refuses"), (Dial::Unanswered, "silent")] {
        let s = Scene::new(&format!("dialled-by-domain-{nth}"), two_servers()).await;
        s.net.streams().set_dial(FIRST.parse().unwrap(), dial);
        s.is_served_by(&s.second).await;
        s.is_served_by(&s.second).await;
        s.finish().await;
    }
}

/// No call waits for a lookup: a domain that leads nowhere yet is one not connected.
#[tokio::test(start_paused = true)]
async fn a_domain_that_leads_nowhere_fails_the_call_at_once_until_it_does() {
    let names = Arc::new(MemoryNames::default());
    let s = Scene::new("dialled-by-domain-nowhere", names.clone()).await;
    let asked = tokio::time::Instant::now();
    let node = NODE.parse().unwrap();
    let mut call = s.alice.invite(&s.first).with_sdp(OFFER_SDP).through(node).send().await;
    call.expect(480).await;
    assert!(asked.elapsed() < Duration::from_secs(1), "{:?}", asked.elapsed());
    names.serve(DOMAIN, &[(1, 0, 5060, "a.example.net")]);
    names.point("a.example.net", &["192.0.2.2"]);
    s.h.advance(Duration::from_secs(21)).await;
    s.is_served_by(&s.first).await;
    s.finish().await;
}
