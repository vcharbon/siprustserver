//! Which connection of a peer the answer to its request goes on, and what each side is
//! told of the peer behind a message: a worker who sent it, the outside face whom it is
//! for. The core stands between a listener over TLS or TCP and the link of its worker.

use std::sync::Mutex;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipParser, Transport};
use sip_net::stream::{PeerCertificate, PeerName, TlsVersion};
use sip_net::{Handed, UdpEndpointCounters};

use super::*;
use crate::addr::ProxyAddr;
use crate::core::{ExternalFaceParts, ProxyCoreBuilder};
use crate::registry::static_reg::StaticWorkerRegistry;
use crate::registry::{WorkerEntry, WorkerRegistry};
use crate::strategies::forward_all::ForwardAllStrategy;

pub(in crate::core) const OUTSIDE: &str = "198.51.100.1:5061";
pub(in crate::core) const INSIDE: &str = "192.0.2.1:5080";
pub(in crate::core) const WORKER: &str = "192.0.2.8:5060";
/// Another outside address of the proxy, of one realm with [`OUTSIDE`].
const SECOND: &str = "198.51.100.2:5061";
/// Where the caller's connection comes from, which nobody listens at.
pub(in crate::core) const CALLER: &str = "203.0.113.10:49152";

pub(in crate::core) fn at(addr: &str) -> SocketAddr {
    addr.parse().expect("an address")
}

/// What left a face: the face, for whom, to where, and the message.
pub(in crate::core) type Sent = (Face, String, SocketAddr, SipMessage);

/// Where a face panics, once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::core) enum Panics {
    /// As it is asked which connection or which box a message goes to.
    Asked,
    /// Behind a message that left by this face.
    Sent(Face),
}

struct Tap {
    face: Face,
    addr: SocketAddr,
    transport: Transport,
    sent: Arc<Mutex<Vec<Sent>>>,
    closed: Arc<Mutex<Option<Face>>>,
    /// What its core reads, in order; nothing more comes.
    arriving: Arc<Mutex<Vec<UdpPacket>>>,
    /// Where the boxes connected here are, whatever name they prove.
    boxes: Vec<SocketAddr>,
    /// The connections that ended.
    ended: Arc<Mutex<Vec<u64>>>,
    panics: Arc<Mutex<Option<Panics>>>,
}

impl Tap {
    fn panics_if_due(&self, here: Panics) {
        let is_due = self.panics.lock().unwrap().take_if(|due| *due == here).is_some();
        assert!(!is_due, "expected: injected");
    }

    fn took(&self, whose: String, dst: SocketAddr, buf: &[u8]) -> Result<(), SendError> {
        if *self.closed.lock().unwrap() == Some(self.face) {
            let kind = sip_net::SendErrorKind::NotConnected;
            return Err(SendError { message: "no connection".into(), kind });
        }
        self.sent.lock().unwrap().push((self.face, whose, dst, parsed(buf)));
        self.panics_if_due(Panics::Sent(self.face));
        Ok(())
    }
}

pub(in crate::core) fn parsed(buf: &[u8]) -> SipMessage {
    CustomParser::new().parse(buf).expect("the core sends what parses")
}

#[async_trait]
impl UdpEndpoint for Tap {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.took("whoever is there".into(), dst, buf)
    }
    async fn send_on(&self, buf: &[u8], dst: SocketAddr, to: &Recipient) -> Result<(), SendError> {
        let whose = match to {
            Recipient::Connection(connection) => format!("connection {}", connection.number()),
            Recipient::Peer(peer) => format!("peer {}", peer.name),
            Recipient::Handed(handed) => format!("handed, {handed:?}"),
        };
        self.took(whose, dst, buf)
    }
    async fn pass_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        origin: Origin<'_>,
        other: Option<SocketAddr>,
    ) -> Result<(), SendError> {
        let whose = match origin {
            Origin::InZone(zone) => format!("from the zone {zone}"),
            Origin::Nobody => "from nobody known".into(),
            Origin::Unreached => "nobody was reached".into(),
            Origin::Elsewhere(handed) => format!("elsewhere, {handed:?}"),
            Origin::Peer(peer) => {
                let shown = if peer.certificate.is_some() { " with its certificate" } else { "" };
                format!("from {}{shown}", peer.name)
            }
        };
        let or_else = other.map(|other| format!(", else to {other}")).unwrap_or_default();
        let whose = whose + &or_else;
        self.took(whose, dst, buf)
    }
    fn connection_of(&self, number: u64, _: Option<&PeerName>) -> Option<ConnectionId> {
        self.panics_if_due(Panics::Asked);
        Some(ConnectionId::new(number))
    }
    fn is_open_to(&self, _: &PeerName, at: OpenAt) -> bool {
        self.panics_if_due(Panics::Asked);
        match at {
            OpenAt::On(connection) => !self.ended.lock().unwrap().contains(&connection.number()),
            OpenAt::Exactly(address) => self.boxes.contains(&address),
            OpenAt::From(ip) => self.boxes.iter().any(|at| at.ip() == ip),
            OpenAt::Anywhere => !self.boxes.is_empty(),
        }
    }
    fn address_of(&self, _: &PeerName) -> Option<SocketAddr> {
        self.boxes.last().copied()
    }
    fn transport(&self) -> Transport {
        self.transport
    }
    async fn recv(&self) -> Option<UdpPacket> {
        if let Some(packet) = self.try_recv() {
            return Some(packet);
        }
        std::future::pending().await
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        let mut arriving = self.arriving.lock().unwrap();
        (!arriving.is_empty()).then(|| arriving.remove(0))
    }
    fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    fn queue_depth(&self) -> usize {
        0
    }
    fn arrival_age(&self, _: u64) -> std::time::Duration {
        std::time::Duration::ZERO
    }
    fn queue_max(&self) -> usize {
        0
    }
    fn counters(&self) -> UdpEndpointCounters {
        UdpEndpointCounters::default()
    }
}

pub(in crate::core) struct Proxy {
    pub core: ProxyCore,
    sent: Arc<Mutex<Vec<Sent>>>,
    /// The face that carries nothing now, if any.
    pub closed: Arc<Mutex<Option<Face>>>,
    /// What its inside face reads, once the core runs.
    pub arriving_inside: Arc<Mutex<Vec<UdpPacket>>>,
    /// What its outside face reads, once the core runs.
    arriving_outside: Arc<Mutex<Vec<UdpPacket>>>,
    /// The connections that ended.
    ended: Arc<Mutex<Vec<u64>>>,
    pub panics: Arc<Mutex<Option<Panics>>>,
}

/// A proxy whose outside face is over `transport`; `run` tells one start from another.
fn proxy(transport: Transport, run: u64) -> Proxy {
    let worker = ProxyAddr::from(at(WORKER));
    let workers = vec![WorkerEntry::alive("w1", worker.clone())];
    let registry: Arc<dyn WorkerRegistry> = Arc::new(StaticWorkerRegistry::from_entries(workers));
    let strategy = Arc::new(ForwardAllStrategy::new(worker));
    let core = ProxyCoreBuilder::for_test(ProxyAddr::from(at(INSIDE)), strategy, registry);
    built(core, transport, run)
}

/// The proxy `core` is, between [`OUTSIDE`] and the link of its workers.
pub(in crate::core) fn built(core: ProxyCoreBuilder, transport: Transport, run: u64) -> Proxy {
    let sent = Arc::<Mutex<Vec<Sent>>>::default();
    let closed = Arc::<Mutex<Option<Face>>>::default();
    let arriving_inside = Arc::<Mutex<Vec<UdpPacket>>>::default();
    let arriving_outside = Arc::<Mutex<Vec<UdpPacket>>>::default();
    let ended = Arc::<Mutex<Vec<u64>>>::default();
    let panics = Arc::<Mutex<Option<Panics>>>::default();
    let tap = |face, addr| {
        let (sent, closed, ended) = (sent.clone(), closed.clone(), ended.clone());
        let arriving =
            if face == Face::Internal { &arriving_inside } else { &arriving_outside }.clone();
        Box::new(Tap {
            face,
            addr: at(addr),
            transport,
            sent,
            closed,
            arriving,
            boxes: vec![],
            ended,
            panics: panics.clone(),
        })
    };
    let mut core = core
        .clock(Clock::test_at(0))
        .external_face(ExternalFaceParts {
            endpoint: tap(Face::External, OUTSIDE),
            advertised: ProxyAddr::from(at(OUTSIDE)),
        })
        .build(tap(Face::Internal, INSIDE));
    core.run = run;
    Proxy { core, sent, closed, arriving_inside, arriving_outside, ended, panics }
}

impl Proxy {
    /// This proxy with the boxes at `own` connected to [`OUTSIDE`], those at `beside` to
    /// [`SECOND`], and what leaves by that one.
    fn with_boxes(mut self, own: &[&str], beside: &[&str]) -> (Self, Arc<Mutex<Vec<Sent>>>) {
        let sent = Arc::<Mutex<Vec<Sent>>>::default();
        let tap = |addr, boxes: &[&str], sent| Tap {
            face: Face::External,
            addr: at(addr),
            transport: Transport::Tls,
            sent,
            closed: Arc::default(),
            arriving: Arc::default(),
            boxes: boxes.iter().map(|addr| at(addr)).collect(),
            ended: self.ended.clone(),
            panics: self.panics.clone(),
        };
        let outside = self.core.external.as_mut().expect("an outside face");
        outside.endpoint = Arc::new(tap(OUTSIDE, own, self.sent.clone()));
        self.core.beside = vec![(at(SECOND), Arc::new(tap(SECOND, beside, sent.clone())))];
        (self, sent)
    }

    /// What leaves once the core took `msg`, a datagram where it came on no connection.
    pub async fn sends(
        &self,
        msg: SipMessage,
        (src, face): (&str, Face),
        on: Option<OnConnection>,
    ) -> Vec<Sent> {
        let arrival = Arrival { src: at(src), face, on: on.as_ref() };
        match msg {
            SipMessage::Response(resp) => self.core.handle_response(resp, arrival).await,
            request => self.core.handle_request(request, arrival).await,
        }
        self.left()
    }

    /// What left since the last call.
    pub fn left(&self) -> Vec<Sent> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }

    /// What leaves as the core reads `packets` on its inside face.
    pub async fn reads_inside(self, packets: Vec<UdpPacket>) -> Vec<Sent> {
        *self.arriving_inside.lock().unwrap() = packets;
        self.runs().await
    }

    /// What leaves as the core reads `packets` on its outside face.
    pub async fn reads_outside(self, packets: Vec<UdpPacket>) -> Vec<Sent> {
        *self.arriving_outside.lock().unwrap() = packets;
        self.runs().await
    }

    async fn runs(self) -> Vec<Sent> {
        let Self { core, sent, .. } = self;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), core.run()).await;
        let mut sent = sent.lock().unwrap();
        std::mem::take(&mut *sent)
    }

    pub async fn takes(&self, msg: SipMessage, from: (&str, Face), on: OnConnection) -> Sent {
        let mut sent = self.sends(msg, from, Some(on)).await;
        assert_eq!(sent.len(), 1, "one message leaves");
        sent.remove(0)
    }
}

fn carrier(name: &str) -> Arc<PeerIdentity> {
    Arc::new(PeerIdentity {
        name: PeerName::new(name).expect("a name"),
        certificate: Some(PeerCertificate {
            authorities: vec!["ca".into()],
            names: vec![name.into()],
            issuer: vec![1],
            serial: vec![2],
            fingerprint: [3; 32],
        }),
        ends: Ends { local: at(OUTSIDE), peer: at(CALLER) },
        version: TlsVersion::V1_3,
    })
}

pub(in crate::core) fn on_connection(number: u64, peer: Option<&str>) -> OnConnection {
    OnConnection {
        zone: None,
        connection: Some(ConnectionId::new(number)),
        peer: peer.map(carrier),
        meant_for: None,
    }
}

/// What a worker says on its link, for the peer `name`.
pub(in crate::core) fn of_worker(name: Option<&str>) -> OnConnection {
    let name = name.map(|name| PeerName::new(name).expect("a name"));
    let meant_for = name.map(|name| Box::new(PeerAt { name, last_at: None, or_on: Vec::new() }));
    OnConnection { connection: Some(ConnectionId::new(900)), peer: None, zone: None, meant_for }
}

/// A request of the caller, whose Via over `over` names a host it is not reached at.
fn callers(method: &str, over: &str, to_tag: &str, max_forwards: u8) -> SipMessage {
    parsed(
        format!(
            "{method} sip:bob@198.51.100.1 SIP/2.0\r\n\
             Via: SIP/2.0/{over} 203.0.113.77;branch=z9hG4bKcaller-{method}\r\n\
             Max-Forwards: {max_forwards}\r\nFrom: <sip:alice@example.com>;tag=a\r\n\
             To: <sip:bob@example.com>{to_tag}\r\nCall-ID: on-a-connection\r\n\
             CSeq: 1 {method}\r\nContact: <sip:alice@203.0.113.77>\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .as_bytes(),
    )
}

/// The 486 of the worker to `forwarded`, as it read it.
pub(in crate::core) fn answer(forwarded: &SipMessage) -> SipMessage {
    let SipMessage::Request(req) = forwarded else { panic!("a request") };
    let opts = sip_message::generators::GenerateResponseOpts {
        to_tag: Some("w".into()),
        ..Default::default()
    };
    let resp =
        sip_message::generators::generate_response(req, 486, "Busy Here", &opts).expect("a 486");
    SipMessage::Response(resp)
}

#[tokio::test]
async fn an_answer_goes_on_the_connection_its_request_came_in_on() {
    let proxy = proxy(Transport::Tls, 7);
    for number in [41, 42] {
        let invite = callers("INVITE", "TLS", "", 70);
        let on = on_connection(number, Some("carrier.example.com"));
        let (face, whose, dst, forwarded) = proxy.takes(invite, (CALLER, Face::External), on).await;
        assert_eq!((face, dst), (Face::Internal, at(WORKER)));
        assert_eq!(whose, "from carrier.example.com with its certificate");

        let told = of_worker(Some("carrier.example.com"));
        let from = (WORKER, Face::Internal);
        let (face, whose, _, _) = proxy.takes(answer(&forwarded), from, told).await;
        assert_eq!((face, whose), (Face::External, format!("connection {number}")));
    }
}

/// The numbers of connections begin again as the proxy does: one of before says nothing.
#[tokio::test]
async fn a_connection_named_before_a_restart_is_none_of_this_one() {
    for (transport, over, name, expected) in [
        (Transport::Tls, "TLS", Some("carrier.example.com"), "peer carrier.example.com"),
        (Transport::Tcp, "TCP", None, "whoever is there"),
    ] {
        let invite = callers("INVITE", over, "", 70);
        let before = proxy(transport, 7);
        let on = on_connection(41, name);
        let (_, _, _, forwarded) = before.takes(invite, (CALLER, Face::External), on).await;

        let (answer, from) = (answer(&forwarded), (WORKER, Face::Internal));
        let (_, whose, dst, _) = proxy(transport, 8).takes(answer, from, of_worker(name)).await;
        assert_eq!(whose, expected);
        let default_port = if transport == Transport::Tls { 5061 } else { 5060 };
        assert_eq!(dst, SocketAddr::new(at(CALLER).ip(), default_port), "RFC 3261 §18.2.2");
    }
}

#[tokio::test]
async fn the_certificate_goes_with_the_invite_that_opens_a_call_alone() {
    let proxy = proxy(Transport::Tls, 7);
    for (method, to_tag) in [("INVITE", ";tag=b"), ("OPTIONS", "")] {
        let on = on_connection(41, Some("carrier.example.com"));
        let request = callers(method, "TLS", to_tag, 70);
        let (_, whose, _, _) = proxy.takes(request, (CALLER, Face::External), on).await;
        assert_eq!(whose, "from carrier.example.com", "{method}{to_tag}");
    }
}

/// A request this proxy answers itself: a peer reads the answer on its own connection.
#[tokio::test]
async fn an_answer_of_the_proxy_goes_on_the_connection_of_its_request() {
    let proxy = proxy(Transport::Tls, 7);
    let request = callers("INVITE", "TLS", "", 0);
    let on = on_connection(41, Some("carrier.example.com"));
    let (face, whose, _, resp) = proxy.takes(request, (CALLER, Face::External), on).await;
    let SipMessage::Response(resp) = resp else { panic!("a response") };
    assert_eq!((face, resp.status()), (Face::External, 483));
    assert_eq!(whose, "connection 41");
}

/// What the proxy answers a worker stands for the peer its request was for, whose answer
/// alone the worker takes.
#[tokio::test]
async fn an_answer_of_the_proxy_to_a_worker_is_in_the_name_of_the_peer() {
    let proxy = proxy(Transport::Tls, 7);
    let request = parsed(
        format!(
            "INVITE sip:carol@203.0.113.20 SIP/2.0\r\nVia: SIP/2.0/TLS {WORKER};branch=z9hG4bKw\r\n\
             Max-Forwards: 0\r\nFrom: <sip:svc@example.com>;tag=s\r\nTo: <sip:carol@example.com>\r\n\
             Call-ID: of-the-worker\r\nCSeq: 1 INVITE\r\nContact: <sip:svc@{OUTSIDE}>\r\n\
             Route: <sip:{INSIDE};lr>\r\nContent-Length: 0\r\n\r\n"
        )
        .as_bytes(),
    );
    let told = of_worker(Some("other.example.com"));
    let (face, whose, dst, _) = proxy.takes(request, (WORKER, Face::Internal), told).await;
    assert_eq!((face, dst), (Face::Internal, at(WORKER)));
    assert_eq!(whose, "from other.example.com");
}

/// A peer that answers what it was never asked, under a Via that names the connection of
/// another one.
#[tokio::test]
async fn a_peer_reaches_no_connection_of_another_by_the_via_it_writes() {
    let proxy = proxy(Transport::Tls, 7);
    let invite = callers("INVITE", "TLS", "", 70);
    let on = on_connection(41, Some("carrier.example.com"));
    let (_, _, _, forwarded) = proxy.takes(invite, (CALLER, Face::External), on).await;
    let SipMessage::Response(forged) = answer(&forwarded) else { panic!("a response") };

    let on = on_connection(42, Some("other.example.com"));
    let arrival = Arrival { src: at("203.0.113.20:5061"), face: Face::External, on: Some(&on) };
    proxy.core.handle_response(forged.clone(), arrival).await;
    assert_eq!(proxy.sent.lock().unwrap().len(), 0, "it goes nowhere");

    let hops: Vec<Via> = forged.via().iter().cloned().collect();
    let msg = SipMessage::Response(forged);
    let (vias, caller) = ((&hops[0], &hops[1]), ProxyAddr::from(at(CALLER)));
    let (whose, _) = proxy.core.whose_response(&msg, arrival, vias, (Face::External, &caller));
    assert!(matches!(whose, Whose::Address), "{whose:?}");
}

/// Only the proxy says which peer a message came from: what one writes of it goes no
/// further, over connections and over UDP.
#[tokio::test]
async fn the_origin_a_peer_writes_itself_goes_no_further() {
    let forged = |msg: &SipMessage| {
        let line = "X-Siprust-Outside: tls/198.51.100.1:5061;peer=victim.example\r\nCall-ID:";
        let text = String::from_utf8(msg.image().to_vec()).expect("text");
        parsed(text.replace("Call-ID:", line).as_bytes())
    };
    for (over, name) in [(Transport::Tls, "TLS"), (Transport::Udp, "UDP")] {
        let proxy = proxy(over, 7);
        let on = || on_connection(41, Some("carrier.example.com"));
        let invite = forged(&callers("INVITE", name, "", 70));
        let (_, _, _, forwarded) = proxy.takes(invite, (CALLER, Face::External), on()).await;
        assert!(!format!("{forwarded:?}").contains("victim"), "{name}: {forwarded:?}");

        let SipMessage::Response(to_a_worker) = forged(&answer_to_a_worker(name)) else {
            panic!("a response")
        };
        let from = (CALLER, Face::External);
        let relayed = proxy.takes(SipMessage::Response(to_a_worker), from, on()).await;
        assert!(!format!("{:?}", relayed.3).contains("victim"), "{name}: {relayed:?}");
    }
}

const BOX_A: &str = "203.0.113.21:5061";
const BOX_B: &str = "203.0.113.22:5061";

/// The peer of one name whose boxes may be at either address, last heard at `last_at`.
fn either_box(last_at: Option<&str>) -> PeerAt {
    let name = PeerName::new("carrier.example.com").expect("a name");
    PeerAt { name, last_at: last_at.map(at), or_on: vec![at(SECOND)] }
}

/// Two boxes prove one name, each connected to another address of the realm: the one that
/// has the call is written to, wherever it is connected.
#[tokio::test]
async fn a_message_leaves_by_the_address_its_own_box_is_connected_to() {
    let same_ip = "203.0.113.22:49152";
    let nowhere = "203.0.113.99:5061";
    for (own, beside) in [(BOX_A, BOX_B), (BOX_B, BOX_A)] {
        let (proxy, _) = proxy(Transport::Tls, 7).with_boxes(&[own], &[beside]);
        let by = |to: Option<&str>, last_at| {
            let (listener, to) = proxy.core.listener_for(&either_box(last_at), to.map(at));
            (listener.local_addr(), to)
        };
        let has = |the_box: &str| if own == the_box { at(OUTSIDE) } else { at(SECOND) };
        for (to, last_at, the_box) in [
            (Some(BOX_A), None, BOX_A),
            (Some(BOX_B), None, BOX_B),
            (Some(BOX_B), Some(BOX_A), BOX_B),
            (Some(same_ip), None, BOX_B),
            (Some(same_ip), Some(BOX_B), BOX_B),
            (Some(nowhere), Some(BOX_B), BOX_B),
            (Some(nowhere), Some(BOX_A), BOX_A),
        ] {
            assert_eq!(by(to, last_at), (has(the_box), to.map(at)), "{to:?} {last_at:?}");
        }
        for the_box in [BOX_A, BOX_B] {
            assert_eq!(by(None, Some(the_box)), (has(the_box), Some(at(the_box))));
        }
        assert_eq!(by(Some(nowhere), None).0, at(OUTSIDE), "any will do: the one it is for");
        let mut elsewhere = either_box(Some(beside));
        elsewhere.or_on.clear();
        let alone = proxy.core.listener_for(&elsewhere, Some(at(beside))).0.local_addr();
        assert_eq!(alone, at(OUTSIDE), "the addresses are not of one realm");
    }
    let (proxy, _) = proxy(Transport::Tls, 7).with_boxes(&[], &[BOX_B]);
    let (listener, to) = proxy.core.listener_for(&either_box(None), None);
    assert_eq!((listener.local_addr(), to), (at(SECOND), Some(at(BOX_B))));
}

/// What another proxy hands over is written to the box it was for.
#[tokio::test]
async fn a_message_handed_over_reaches_its_own_box() {
    let (proxy, by_the_second) = proxy(Transport::Tls, 7).with_boxes(&[BOX_A], &[BOX_B]);
    let bye = callers("BYE", "TLS", ";tag=b", 70);
    let PeerAt { name, or_on, .. } = either_box(None);
    let handed = Handed { to: Some(at(BOX_B)), peer: Some(name), or_on };
    proxy.core.write_handed(bye.image().clone(), handed).await;
    assert_eq!(proxy.left().len(), 0);
    let sent = std::mem::take(&mut *by_the_second.lock().unwrap());
    assert_eq!(sent.iter().map(|sent| sent.2).collect::<Vec<_>>(), [at(BOX_B)]);
}

/// The caller's connection ended before its answer: the answer goes to the box that asked,
/// at the address of the realm that one is connected to now.
#[tokio::test]
async fn an_answer_whose_connection_ended_leaves_by_the_address_its_peer_is_connected_to() {
    let (proxy, by_the_second) = proxy(Transport::Tls, 7).with_boxes(&[], &[BOX_B]);
    for has_ended in [false, true] {
        let on = on_connection(41, Some("carrier.example.com"));
        let invite = callers("INVITE", "TLS", "", 70);
        let (_, _, _, forwarded) = proxy.takes(invite, (CALLER, Face::External), on).await;
        if has_ended {
            proxy.ended.lock().unwrap().push(41);
        }
        let mut on = of_worker(Some("carrier.example.com"));
        on.meant_for = Some(Box::new(either_box(Some(BOX_B))));
        let left = proxy.sends(answer(&forwarded), (WORKER, Face::Internal), Some(on)).await;
        let whose = |sent: &[Sent]| sent.iter().map(|sent| sent.1.clone()).collect::<Vec<_>>();
        let by_the_second = std::mem::take(&mut *by_the_second.lock().unwrap());
        let expected = if has_ended {
            (vec![], vec!["peer carrier.example.com".to_string()])
        } else {
            (vec!["connection 41".to_string()], vec![])
        };
        assert_eq!((whose(&left), whose(&by_the_second)), expected);
    }
}

/// The answer of a peer to a request the worker sent through the proxy.
fn answer_to_a_worker(over: &str) -> SipMessage {
    parsed(
        format!(
            "SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/{over} {OUTSIDE};branch=z9hG4bKours\r\n\
             Via: SIP/2.0/{over} {WORKER};branch=z9hG4bKworker\r\n\
             From: <sip:bob@example.com>;tag=w\r\nTo: <sip:alice@example.com>;tag=a\r\n\
             Call-ID: of-a-worker\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
        )
        .as_bytes(),
    )
}
