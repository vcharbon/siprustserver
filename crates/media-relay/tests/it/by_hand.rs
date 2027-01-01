//! A network the test fills and reads by hand: a datagram is at its port the
//! moment the test puts it there, whether or not the relay runs. A port gives
//! its datagrams undated, as a socket does, or dated. A send is kept with its
//! instant, and may take time of the paused clock.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use media_relay::{RelayHandle, RelayNotice};
use media_relay_core::{FarAddress, PortPair, RelayConfig, SessionId, Side, Source};
use sip_net::queue::PacketQueue;
use sip_net::{
    BindError, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use tokio::sync::mpsc::Receiver;
use tokio::time::Instant;

use crate::plain::{FIRST_PORT, INACTIVITY, PAIRS, RELAY_IP};

/// How the network's ports behave.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ways {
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

/// A datagram the relay sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    pub from: u16,
    pub to: SocketAddr,
    pub number: u32,
}

struct ByHand {
    ways: Ways,
    origin: Instant,
    ports: Mutex<BTreeMap<u16, Arc<PacketQueue>>>,
    sent: Arc<Mutex<Vec<Sent>>>,
}

struct HandPort {
    at: SocketAddr,
    ways: Ways,
    origin: Instant,
    queue: Arc<PacketQueue>,
    sent: Arc<Mutex<Vec<Sent>>>,
}

fn since_ms(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_millis()).unwrap() + 1
}

#[async_trait]
impl SignalingNetwork for ByHand {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let queue = Arc::new(PacketQueue::new(opts.queue_max));
        self.ports.lock().unwrap().insert(opts.addr.port(), queue.clone());
        let (ways, origin, sent) = (self.ways, self.origin, self.sent.clone());
        Ok(Box::new(HandPort { at: opts.addr, ways, origin, queue, sent }))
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
        if !self.ways.send.is_zero() {
            tokio::time::sleep(self.ways.send).await;
        }
        let number = u32::from_be_bytes(buf[..4].try_into().unwrap());
        self.sent.lock().unwrap().push(Sent { from: self.at.port(), to, number });
        Ok(())
    }
    async fn recv(&self) -> Option<UdpPacket> {
        if self.ways.unawaited == Some(self.at.port()) {
            std::future::pending::<()>().await;
        }
        self.queue.take().await
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.queue.poll()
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
}

impl Hands {
    pub fn new(ways: Ways) -> Self {
        let origin = Instant::now();
        let net = ByHand { ways, origin, ports: Mutex::default(), sent: Arc::default() };
        let net = Arc::new(net);
        let config = RelayConfig::new(RELAY_IP, FIRST_PORT, PAIRS, INACTIVITY).unwrap();
        let (relay, notices) = media_relay::spawn(net.clone(), config);
        Self { net, relay, notices }
    }

    /// Both sides of `session` allocated, side A stated at `a_party` and side
    /// B at `b_party`, its source learned.
    pub async fn call(
        &self,
        session: SessionId,
        [a_party, b_party]: [&str; 2],
    ) -> (PortPair, PortPair) {
        let a = self.relay.allocate(session, Side::A).await.unwrap();
        let b = self.relay.allocate(session, Side::B).await.unwrap();
        let far = FarAddress::new(a_party.parse().unwrap());
        self.relay.expect_far(session, Side::A, far).await.unwrap();
        self.relay.expect_far(session, Side::B, learned(b_party)).await.unwrap();
        (a, b)
    }

    /// A datagram of `number` from `src`, at the relay's port `port` now.
    pub fn put(&self, port: u16, src: &str, number: u32) {
        let mut datagram = vec![0x80; 172];
        datagram[..4].copy_from_slice(&number.to_be_bytes());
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
        self.net.sent.lock().unwrap().clone()
    }
}

/// The far address `party`, its source learned.
pub fn learned(party: &str) -> FarAddress {
    FarAddress::new(party.parse().unwrap()).with_source(Source::Learned)
}
