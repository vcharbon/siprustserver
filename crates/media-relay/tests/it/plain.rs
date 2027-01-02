//! The relay on the plain simulated fabric, 1 ms a hop, behind a network the
//! test gives its costs: what a send and a bind take of the paused clock, and
//! an address no send toward returns from. A send that takes time stands for
//! the processor a datagram costs the relay, which the paused clock counts as
//! none. Parties send numbered datagrams and keep the instant each arrives.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use media_relay::{ExpectFarFailure, RelayHandle, RelayNotice};
use media_relay_core::{FarAddress, FarChange, PortPair, RelayConfig, SessionId, Side};
use sip_net::{
    BindError, BindErrorReason, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint,
    UdpEndpointCounters, UdpPacket, UndeliveredPacket,
};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::mpsc::Receiver;
use tokio::time::Instant;

use crate::keyring::{number_of, numbered, Keyring, Media};

pub const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
pub const FIRST_PORT: u16 = 30000;
pub const PAIRS: u16 = 8;
pub const INACTIVITY: Duration = Duration::from_secs(30);
/// One packet time of a party's stream.
pub const PTIME: Duration = Duration::from_millis(20);

/// What the relay's network costs it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Costs {
    /// How the sides of its sessions cross.
    pub media: Media,
    /// What each send takes.
    pub send: Duration,
    /// A port whose bind takes a time of its own.
    pub bind: Option<(u16, Duration)>,
    /// What each close of a port takes.
    pub close: Duration,
    /// The address a send toward panics.
    pub panics_toward: Option<SocketAddr>,
    /// A port whose bind panics.
    pub panics_binding: Option<u16>,
    /// A port whose first datagram panics as it is read.
    pub panics_reading: Option<u16>,
    /// A port whose counters panic as they are read.
    pub panics_counting: Option<u16>,
    /// A port whose endpoint receives nothing from its first datagram on.
    pub deaf: Option<u16>,
    /// Every bind is refused, for want of a file descriptor.
    pub refuses_binds: bool,
}

struct Costly {
    inner: Arc<dyn SignalingNetwork>,
    costs: Costs,
    binds: Arc<AtomicU64>,
}

#[async_trait]
impl SignalingNetwork for Costly {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        self.binds.fetch_add(1, Ordering::SeqCst);
        if self.costs.refuses_binds {
            let message = "Too many open files".to_owned();
            return Err(BindError { reason: BindErrorReason::OsError, addr: opts.addr, message });
        }
        if let Some((port, takes)) = self.costs.bind {
            if opts.addr.port() == port {
                tokio::time::sleep(takes).await;
            }
        }
        assert_ne!(self.costs.panics_binding, Some(opts.addr.port()), "the bind made to panic");
        let inner = self.inner.bind_udp(opts).await?;
        Ok(Box::new(CostlyEndpoint { inner, costs: self.costs }))
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        self.inner.drain_undeliverable().await
    }

    fn transit_delay_ms(&self) -> Option<u64> {
        self.inner.transit_delay_ms()
    }

    fn in_flight(&self) -> i64 {
        self.inner.in_flight()
    }

    fn bump_in_flight(&self, delta: i64) {
        self.inner.bump_in_flight(delta);
    }

    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.inner.queue_depths()
    }

    async fn await_in_flight(&self, timeout: Duration) {
        self.inner.await_in_flight(timeout).await;
    }
}

struct CostlyEndpoint {
    inner: Box<dyn UdpEndpoint>,
    costs: Costs,
}

#[async_trait]
impl UdpEndpoint for CostlyEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        assert_ne!(self.costs.panics_toward, Some(dst), "the send the test makes panic");
        if !self.costs.send.is_zero() {
            tokio::time::sleep(self.costs.send).await;
        }
        self.inner.send_to(buf, dst).await
    }
    async fn close(&self) {
        if !self.costs.close.is_zero() {
            tokio::time::sleep(self.costs.close).await;
        }
        self.inner.close().await
    }
    async fn recv(&self) -> Option<UdpPacket> {
        let packet = self.inner.recv().await;
        let port = self.inner.local_addr().port();
        assert_ne!(self.costs.panics_reading, Some(port), "the read made to panic");
        packet.filter(|_| self.costs.deaf != Some(port))
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.inner.try_recv()
    }
    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }
    fn queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }
    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        self.inner.arrival_age(arrival_ms)
    }
    fn queue_max(&self) -> usize {
        self.inner.queue_max()
    }
    fn counters(&self) -> UdpEndpointCounters {
        let port = self.inner.local_addr().port();
        assert_ne!(self.costs.panics_counting, Some(port), "the count made to panic");
        self.inner.counters()
    }
}

/// A relay of [`PAIRS`] pairs from [`FIRST_PORT`] and the fabric under it.
pub struct Plain {
    pub net: Arc<dyn SignalingNetwork>,
    pub relay: RelayHandle,
    pub notices: Receiver<RelayNotice>,
    pub keys: Keyring,
    /// The binds the relay asked for.
    pub binds: Arc<AtomicU64>,
}

impl Plain {
    pub fn new(costs: Costs) -> Self {
        Self::over(costs, PAIRS, NonZeroUsize::MIN)
    }

    /// A relay of `pairs` pairs, its sessions spread over `owners` owners.
    pub fn over(costs: Costs, pairs: u16, owners: NonZeroUsize) -> Self {
        let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
        let config = RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, INACTIVITY).unwrap();
        let binds = Arc::new(AtomicU64::new(0));
        let costly = Arc::new(Costly { inner: net.clone(), costs, binds: binds.clone() });
        let (relay, notices) = media_relay::spawn_with_owners(costly, config, owners);
        Self { net, relay, notices, keys: Keyring::new(costs.media), binds }
    }

    /// Both sides of `session` opened under `name`, side A facing `a_party`
    /// and side B facing `b_party`.
    pub async fn call(
        &self,
        session: SessionId,
        name: &str,
        [a_party, b_party]: [&str; 2],
    ) -> (PortPair, PortPair) {
        let a = self.keys.open(&self.relay, session, name, Side::A).await;
        let b = self.keys.open(&self.relay, session, name, Side::B).await;
        for (side, party) in [(Side::A, a_party), (Side::B, b_party)] {
            let far = FarAddress::new(party.parse().unwrap());
            self.state(session, side, far).await.unwrap();
        }
        (a, b)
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

    /// The party at `addr`, hearing from now on.
    pub async fn party(&self, addr: &str) -> Party {
        self.party_behind(addr, addr).await
    }

    /// The party stated at `stated`, heard from and hearing at `addr`.
    pub async fn party_behind(&self, addr: &str, stated: &str) -> Party {
        let opts = BindUdpOpts::new(addr.parse().unwrap(), 1 << 14);
        let bound = self.net.bind_udp(opts).await.unwrap();
        let endpoint: Arc<dyn UdpEndpoint> = match self.keys.party(stated) {
            Some(media) => Arc::new(media.secure(bound)),
            None => Arc::from(bound),
        };
        let heard: Arc<Mutex<Vec<(u32, Instant)>>> = Arc::default();
        let (hears, keeps) = (endpoint.clone(), heard.clone());
        tokio::spawn(async move {
            while let Some(packet) = hears.recv().await {
                keeps.lock().unwrap().push((number_of(&packet.raw), Instant::now()));
            }
        });
        Party { endpoint, heard }
    }

    /// Whether `port` of the relay is free on the network.
    pub async fn is_free(&self, port: u16) -> bool {
        self.net.bind_udp(BindUdpOpts::new(at(port), 8)).await.is_ok()
    }
}

/// The relay's address of local port `port`.
pub fn at(port: u16) -> SocketAddr {
    SocketAddr::new(RELAY_IP, port)
}

/// A party sending numbered datagrams of one packet of PCMU's length.
pub struct Party {
    endpoint: Arc<dyn UdpEndpoint>,
    heard: Arc<Mutex<Vec<(u32, Instant)>>>,
}

impl Party {
    pub async fn send(&self, number: u32, to: SocketAddr) {
        self.send_sized(number, 172, to).await;
    }

    /// [`send`](Self::send) of a datagram of `len` bytes.
    pub async fn send_sized(&self, number: u32, len: usize, to: SocketAddr) {
        self.endpoint.send_to(&numbered(number, len), to).await.unwrap();
    }

    /// The numbers heard so far, in the order they arrived.
    pub fn heard(&self) -> Vec<u32> {
        self.heard.lock().unwrap().iter().map(|(number, _)| *number).collect()
    }

    /// The longest of the times from `sent[number]` to the arrival of
    /// `number`, over what was heard.
    pub fn worst_delay(&self, sent: &[Instant]) -> Duration {
        let heard = self.heard.lock().unwrap();
        heard.iter().map(|(n, at)| *at - sent[*n as usize]).max().unwrap_or_default()
    }
}
