//! A network the test fills and reads by hand: a datagram is at its port the
//! moment the test puts it there, whether or not the relay runs. A port gives
//! its datagrams undated, as a socket does, or dated. A send is kept with its
//! instant, and may take time of the paused clock.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use media_relay::{ExpectFarFailure, RelayHandle, RelayNotice};
use media_relay_core::{FarAddress, FarChange, PortPair, RelayConfig, SessionId, Side, Source};
use sip_net::queue::PacketQueue;
use sip_net::{
    BindError, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use srtp::{Protector, Unprotector};
use tokio::sync::mpsc::Receiver;
use tokio::time::Instant;

use crate::keyring::{copy, number_of, numbered, Keyring, Media};
use crate::plain::{FIRST_PORT, INACTIVITY, PAIRS, RELAY_IP};

/// How the network's ports behave.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ways {
    /// How the sides of its sessions cross.
    pub media: Media,
    /// A datagram is dated by the instant it was put at its port.
    pub dated: bool,
    /// What each send takes.
    pub send: Duration,
    /// A port that gives nothing to who awaits it, its datagrams waiting for
    /// who looks.
    pub unawaited: Option<u16>,
    /// A port that panics as its first datagram is dated.
    pub panics_dating: Option<u16>,
}

/// The sources a party holds.
const MAX_SOURCES: NonZeroU16 = NonZeroU16::new(8).unwrap();

/// The number of a datagram its party cannot open.
pub const UNREADABLE: u32 = u32::MAX;

/// A datagram the relay sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    pub from: u16,
    pub to: SocketAddr,
    pub number: u32,
}

/// What a port was given to send, as it was given it.
#[derive(Debug, Clone)]
pub struct Handed {
    pub from: u16,
    pub bytes: Vec<u8>,
}

/// The SRTP of a side's party.
struct PartyContexts {
    speaks: Protector,
    hears: Unprotector,
}

/// What the ports of one network keep.
#[derive(Default)]
struct Kept {
    sent: Mutex<Vec<Sent>>,
    handed: Mutex<Vec<Handed>>,
    /// The port of each datagram the relay read, in order.
    read_from: Mutex<Vec<u16>>,
    /// The party of each port whose side is secured.
    parties: Mutex<BTreeMap<u16, Arc<Mutex<PartyContexts>>>>,
}

impl Kept {
    fn party(&self, port: u16) -> Option<Arc<Mutex<PartyContexts>>> {
        self.parties.lock().unwrap().get(&port).cloned()
    }

    /// `datagram` as the party of `port` sends it.
    fn sealed(&self, port: u16, datagram: Vec<u8>) -> Vec<u8> {
        let Some(party) = self.party(port) else { return datagram };
        let len = datagram.len();
        let mut buffer = datagram;
        buffer.resize(len + 32, 0);
        let sealed = party.lock().unwrap().speaks.protect_rtp(&mut buffer, len).unwrap().len();
        buffer.truncate(sealed);
        buffer
    }

    /// The number the party of `port` reads in `datagram`.
    fn read(&self, port: u16, datagram: &[u8]) -> u32 {
        let Some(party) = self.party(port) else { return number_of(datagram) };
        let mut buffer = datagram.to_vec();
        let mut party = party.lock().unwrap();
        party.hears.unprotect_rtp(&mut buffer).map_or(UNREADABLE, number_of)
    }
}

struct ByHand {
    ways: Ways,
    origin: Instant,
    ports: Mutex<BTreeMap<u16, Arc<PacketQueue>>>,
    kept: Arc<Kept>,
}

struct HandPort {
    at: SocketAddr,
    ways: Ways,
    origin: Instant,
    queue: Arc<PacketQueue>,
    kept: Arc<Kept>,
}

fn since_ms(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_millis()).unwrap() + 1
}

#[async_trait]
impl SignalingNetwork for ByHand {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let queue = Arc::new(PacketQueue::new(opts.queue_max));
        self.ports.lock().unwrap().insert(opts.addr.port(), queue.clone());
        let (ways, origin, kept) = (self.ways, self.origin, self.kept.clone());
        Ok(Box::new(HandPort { at: opts.addr, ways, origin, queue, kept }))
    }
    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        Vec::new()
    }
    fn transit_delay_ms(&self) -> Option<u64> {
        None
    }
    fn in_flight(&self) -> i64 {
        0
    }
    fn bump_in_flight(&self, _delta: i64) {}
    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        Vec::new()
    }
    async fn await_in_flight(&self, _timeout: Duration) {}
}

#[async_trait]
impl UdpEndpoint for HandPort {
    async fn send_to(&self, buf: &[u8], to: SocketAddr) -> Result<(), SendError> {
        let from = self.at.port();
        let number = self.kept.read(from, buf);
        self.kept.handed.lock().unwrap().push(Handed { from, bytes: buf.to_vec() });
        if !self.ways.send.is_zero() {
            tokio::time::sleep(self.ways.send).await;
        }
        self.kept.sent.lock().unwrap().push(Sent { from, to, number });
        Ok(())
    }
    async fn recv(&self) -> Option<UdpPacket> {
        if self.ways.unawaited == Some(self.at.port()) {
            std::future::pending::<()>().await;
        }
        let taken = self.queue.take().await;
        self.kept.read_from.lock().unwrap().push(self.at.port());
        taken
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        let taken = self.queue.poll();
        if taken.is_some() {
            self.kept.read_from.lock().unwrap().push(self.at.port());
        }
        taken
    }
    fn local_addr(&self) -> SocketAddr {
        self.at
    }
    fn queue_depth(&self) -> usize {
        self.queue.depth()
    }
    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        assert_ne!(self.ways.panics_dating, Some(self.at.port()), "the dating made to panic");
        if arrival_ms == 0 {
            return Duration::ZERO;
        }
        Duration::from_millis(since_ms(self.origin) - arrival_ms)
    }
    fn queue_max(&self) -> usize {
        self.queue.capacity()
    }
    fn counters(&self) -> UdpEndpointCounters {
        UdpEndpointCounters::default()
    }
}

/// A relay of [`PAIRS`] pairs and one owner on a network filled by hand.
pub struct Hands {
    net: Arc<ByHand>,
    pub relay: RelayHandle,
    pub notices: Receiver<RelayNotice>,
    pub keys: Keyring,
}

impl Hands {
    pub fn new(ways: Ways) -> Self {
        let origin = Instant::now();
        let net = ByHand { ways, origin, ports: Mutex::default(), kept: Arc::default() };
        let net = Arc::new(net);
        let config = RelayConfig::new(RELAY_IP, FIRST_PORT, PAIRS, INACTIVITY).unwrap();
        let (relay, notices) = media_relay::spawn(net.clone(), config);
        Self { net, relay, notices, keys: Keyring::new(ways.media) }
    }

    /// Both sides of `session` allocated, side A stated at `a_party` and side
    /// B at `b_party`, its source learned.
    pub async fn call(
        &self,
        session: SessionId,
        [a_party, b_party]: [&str; 2],
    ) -> (PortPair, PortPair) {
        let a = self.open(session, Side::A).await;
        let b = self.open(session, Side::B).await;
        let far = FarAddress::new(a_party.parse().unwrap());
        self.state(session, Side::A, far).await.unwrap();
        self.state(session, Side::B, learned(b_party)).await.unwrap();
        (a, b)
    }

    /// `side` of `session` opened, its party told its keys.
    pub async fn open(&self, session: SessionId, side: Side) -> PortPair {
        let ports = self.keys.open(&self.relay, session, "by-hand", side).await;
        self.key(session, side, ports);
        ports
    }

    /// The party of `side`, whose ports are `ports`, speaks and hears under the
    /// keys the side has now, each context from its start.
    pub fn key(&self, session: SessionId, side: Side, ports: PortPair) {
        let Some([ours, party]) = self.keys.keys(session, side) else { return };
        let hears = Unprotector::new(ours, MAX_SOURCES);
        let speaks = Protector::new(copy(&party), MAX_SOURCES);
        let party = Arc::new(Mutex::new(PartyContexts { speaks, hears }));
        let mut parties = self.net.kept.parties.lock().unwrap();
        parties.insert(ports.rtp, party.clone());
        parties.insert(ports.rtcp, party);
    }

    /// State `side` of `session` at `far`, with its keys where it is secured.
    pub async fn state(
        &self,
        session: SessionId,
        side: Side,
        far: FarAddress,
    ) -> Result<FarChange, ExpectFarFailure> {
        self.keys.state(&self.relay, session, side, far).await
    }

    /// A datagram of `number` from `src`, at the relay's port `port` now.
    pub fn put(&self, port: u16, src: &str, number: u32) {
        self.put_bytes(port, src, self.net.kept.sealed(port, numbered(number, 172)));
    }

    /// `datagram` from `src`, at the relay's port `port` now.
    pub fn put_bytes(&self, port: u16, src: &str, datagram: Vec<u8>) {
        let arrival_ms = if self.net.ways.dated { since_ms(self.net.origin) } else { 0 };
        let packet = UdpPacket::unparsed(datagram, src.parse().unwrap(), arrival_ms);
        assert!(self.net.ports.lock().unwrap()[&port].offer(packet), "port {port} has room");
    }

    /// The datagrams that wait at the relay's port `port`, unread.
    pub fn waiting(&self, port: u16) -> usize {
        self.net.ports.lock().unwrap()[&port].depth()
    }

    /// What the relay sent so far, in order.
    pub fn sent(&self) -> Vec<Sent> {
        self.net.kept.sent.lock().unwrap().clone()
    }

    /// The port of each datagram the relay read so far, in order.
    pub fn read_from(&self) -> Vec<u16> {
        self.net.kept.read_from.lock().unwrap().clone()
    }

    /// What the relay's ports were given to send so far, in order, a send that
    /// takes time among them from its start.
    pub fn handed(&self) -> Vec<Handed> {
        self.net.kept.handed.lock().unwrap().clone()
    }
}

/// The far address `party`, its source learned.
pub fn learned(party: &str) -> FarAddress {
    FarAddress::new(party.parse().unwrap()).with_source(Source::Learned)
}
