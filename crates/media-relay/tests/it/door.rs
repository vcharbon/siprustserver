//! The SRTP of parties at the ports of the relay that serves them: the fabric
//! carries their media in the clear, as the run records it, and the relay reads
//! and sends it protected. What a port receives is protected under the key of its
//! side's party, whoever sent it, but one that party cannot send, a number twice,
//! which stays as it is. What a port sends is opened as the party would, and one
//! that does not open fails the test.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use media_relay_core::PortPair;
use sip_net::{
    BindError, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use srtp::{MasterKey, Protector, Unprotector};

use crate::keyring::copy;

/// The sources a party holds.
const MAX_SOURCES: NonZeroU16 = NonZeroU16::new(8).unwrap();

/// The SRTP of a side's party, each context from its start.
pub struct PartyContexts {
    speaks: Protector,
    hears: Unprotector,
}

fn is_rtcp(datagram: &[u8]) -> bool {
    datagram.get(1).is_some_and(|octet| (192..224).contains(octet))
}

impl PartyContexts {
    /// Of the relay's key and the party's own.
    pub fn new([ours, party]: [Arc<MasterKey>; 2]) -> Self {
        let hears = Unprotector::new(ours, MAX_SOURCES);
        Self { speaks: Protector::new(copy(&party), MAX_SOURCES), hears }
    }

    /// `datagram` as the party sends it; `None` for a number it sent before.
    pub fn sealed(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let mut buffer = datagram.to_vec();
        buffer.resize(datagram.len() + 32, 0);
        let sealed = if is_rtcp(datagram) {
            self.speaks.protect_rtcp(&mut buffer, datagram.len())
        } else {
            self.speaks.protect_rtp(&mut buffer, datagram.len())
        };
        sealed.ok().map(<[u8]>::to_vec)
    }

    /// `datagram` as the party reads it, where it can.
    pub fn opened(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let mut buffer = datagram.to_vec();
        let opened = if is_rtcp(datagram) {
            self.hears.unprotect_rtcp(&mut buffer)
        } else {
            self.hears.unprotect_rtp(&mut buffer)
        };
        opened.ok().map(<[u8]>::to_vec)
    }
}

/// The party of each port whose side is secured.
#[derive(Clone, Default)]
pub struct Parties(Arc<Mutex<BTreeMap<u16, Arc<Mutex<PartyContexts>>>>>);

impl Parties {
    /// The party of the side whose ports are `ports`, under `keys` from now on;
    /// one of a side in the clear has none.
    pub fn key(&self, ports: PortPair, keys: Option<[Arc<MasterKey>; 2]>) {
        let mut parties = self.0.lock().unwrap();
        let party = keys.map(|keys| Arc::new(Mutex::new(PartyContexts::new(keys))));
        for port in [ports.rtp, ports.rtcp] {
            match &party {
                Some(party) => parties.insert(port, party.clone()),
                None => parties.remove(&port),
            };
        }
    }

    fn party(&self, port: u16) -> Option<Arc<Mutex<PartyContexts>>> {
        self.0.lock().unwrap().get(&port).cloned()
    }

    /// `datagram` as the party of `port` sends it; `None` for a number it sent
    /// before.
    pub fn sealed(&self, port: u16, datagram: &[u8]) -> Option<Vec<u8>> {
        match self.party(port) {
            Some(party) => party.lock().unwrap().sealed(datagram),
            None => Some(datagram.to_vec()),
        }
    }

    /// `datagram` as the party of `port` reads it, where it can.
    pub fn opened(&self, port: u16, datagram: &[u8]) -> Option<Vec<u8>> {
        match self.party(port) {
            Some(party) => party.lock().unwrap().opened(datagram),
            None => Some(datagram.to_vec()),
        }
    }
}

/// `inner`, the door of `parties` at each port bound there.
pub struct DoorNetwork {
    pub inner: Arc<dyn SignalingNetwork>,
    pub parties: Parties,
}

struct DoorEndpoint {
    inner: Box<dyn UdpEndpoint>,
    parties: Parties,
}

#[async_trait]
impl SignalingNetwork for DoorNetwork {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let inner = self.inner.bind_udp(opts).await?;
        Ok(Box::new(DoorEndpoint { inner, parties: self.parties.clone() }))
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

impl DoorEndpoint {
    fn sealed(&self, packet: UdpPacket) -> UdpPacket {
        match self.parties.sealed(self.local_addr().port(), &packet.raw) {
            Some(raw) => UdpPacket { raw: raw.into(), ..packet },
            None => packet,
        }
    }
}

#[async_trait]
impl UdpEndpoint for DoorEndpoint {
    async fn send_to(&self, buf: &[u8], to: SocketAddr) -> Result<(), SendError> {
        let opened = self.parties.opened(self.local_addr().port(), buf);
        self.inner.send_to(&opened.expect("its party opens what the relay sends"), to).await
    }
    async fn close(&self) {
        self.inner.close().await;
    }
    async fn recv(&self) -> Option<UdpPacket> {
        self.inner.recv().await.map(|packet| self.sealed(packet))
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.inner.try_recv().map(|packet| self.sealed(packet))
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
        self.inner.counters()
    }
}
