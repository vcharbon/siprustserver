//! The SRTP of a call's parties, at the relay's ports: a relay that ends SRTP
//! plays with parties whose media the run records in the clear. What a party
//! sends is protected as the relay reads it, and what the relay sends is opened
//! before the fabric, each under the keys of the last statement of the side the
//! relay took; a datagram that does not open goes no further, and is counted.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, FarSecurity, Open,
    Probe, RelayKey, Renew, Unreachable,
};
use media_anchor::RelayAnchor;
use sip_net::{
    BindError, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use srtp::{sdes, MasterKey, Protector, Unprotector};

const MAX_SOURCES: NonZeroU16 = NonZeroU16::new(8).unwrap();

/// The SRTP of one side's party.
#[derive(Clone, Default)]
struct Party(Arc<Mutex<Option<Contexts>>>);

struct Contexts {
    of: [Arc<MasterKey>; 2],
    speaks: Protector,
    hears: Unprotector,
}

/// What of the door a test reads.
#[derive(Default)]
struct Kept {
    /// The party of each port whose side is secured.
    parties: BTreeMap<SocketAddr, Party>,
    sides: BTreeMap<(String, bool), [SocketAddr; 2]>,
    granted: Vec<RelayKey>,
    unopened: usize,
}

/// The door of one relay, and the port its B2BUA drives.
pub struct Door {
    kept: Arc<Mutex<Kept>>,
}

fn copy(key: &MasterKey) -> MasterKey {
    sdes::read(key.suite(), sdes::write(key).as_str()).unwrap().key
}

fn is_rtcp(datagram: &[u8]) -> bool {
    datagram.get(1).is_some_and(|octet| (192..224).contains(octet))
}

impl Contexts {
    fn new([ours, party]: [Arc<MasterKey>; 2]) -> Self {
        let speaks = Protector::new(copy(&party), MAX_SOURCES);
        let hears = Unprotector::new(ours.clone(), MAX_SOURCES);
        Self { of: [ours, party], speaks, hears }
    }

    /// Under `keys`, a context whose key is the same going on.
    fn told(&mut self, keys: [Arc<MasterKey>; 2]) {
        let told = Self::new(keys);
        let is_same =
            |at: usize| sdes::write(&self.of[at]).as_str() == sdes::write(&told.of[at]).as_str();
        let (hears_on, speaks_on) = (is_same(0), is_same(1));
        if !hears_on {
            self.hears = told.hears;
        }
        if !speaks_on {
            self.speaks = told.speaks;
        }
        self.of = told.of;
    }

    fn sealed(&mut self, datagram: &[u8]) -> Vec<u8> {
        let mut buffer = datagram.to_vec();
        buffer.resize(datagram.len() + 32, 0);
        let sealed = if is_rtcp(datagram) {
            self.speaks.protect_rtcp(&mut buffer, datagram.len())
        } else {
            self.speaks.protect_rtp(&mut buffer, datagram.len())
        };
        sealed.unwrap().to_vec()
    }

    fn opened(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let mut buffer = datagram.to_vec();
        let opened = if is_rtcp(datagram) {
            self.hears.unprotect_rtcp(&mut buffer)
        } else {
            self.hears.unprotect_rtp(&mut buffer)
        };
        opened.ok().map(<[u8]>::to_vec)
    }
}

impl Door {
    pub fn new() -> Self {
        Self { kept: Arc::default() }
    }

    /// `network` with this door at each port bound there.
    pub fn on(&self, network: Arc<dyn SignalingNetwork>) -> Arc<dyn SignalingNetwork> {
        Arc::new(DoorNetwork { inner: network, kept: self.kept.clone() })
    }

    /// `anchor` as the B2BUA drives it, each statement taken told the parties.
    pub fn telling(&self, anchor: RelayAnchor) -> Arc<dyn AnchorPort> {
        Arc::new(Telling { inner: anchor, kept: self.kept.clone() })
    }

    /// Every key the relay granted so far, in order.
    pub fn granted(&self) -> Vec<Arc<MasterKey>> {
        self.kept.lock().unwrap().granted.iter().map(|granted| granted.key.clone()).collect()
    }

    /// The datagrams the relay sent that their party could not open.
    pub fn unopened(&self) -> usize {
        self.kept.lock().unwrap().unopened
    }
}

struct Telling {
    inner: RelayAnchor,
    kept: Arc<Mutex<Kept>>,
}

#[async_trait]
impl AnchorPort for Telling {
    fn pair(&self) -> &str {
        self.inner.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        let grant = self.inner.open(open).await?;
        let mut kept = self.kept.lock().unwrap();
        for (callee, rtp, keys) in
            [(false, grant.caller, &grant.keys.caller), (true, grant.callee, &grant.keys.callee)]
        {
            let ports = [rtp, SocketAddr::new(rtp.ip(), rtp.port() + 1)];
            kept.sides.insert((open.session.clone(), callee), ports);
            kept.granted.extend(keys.iter().cloned());
            let party = Party::default();
            for port in ports {
                kept.parties.remove(&port);
                if !keys.is_empty() {
                    kept.parties.insert(port, party.clone());
                }
            }
        }
        Ok(grant)
    }

    async fn renew(&self, renew: &Renew) -> Result<Vec<RelayKey>, AnchorRefused> {
        let keys = self.inner.renew(renew).await?;
        self.kept.lock().unwrap().granted.extend(keys.iter().cloned());
        Ok(keys)
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        let answer = self.inner.send(command).await?;
        let AnchorCommand::Far(far) = command else { return Ok(answer) };
        let FarSecurity::Secured(Some(keys)) = &far.security else { return Ok(answer) };
        if let (Answer::Taken, Some((party, ours))) = (&answer, keys.both()) {
            let keys = [ours.clone(), party.clone()];
            let kept = self.kept.lock().unwrap();
            let side = (far.session.clone(), far.side == AnchorSideId::Callee);
            let party = &kept.parties[&kept.sides[&side][0]];
            let mut contexts = party.0.lock().unwrap();
            match contexts.as_mut() {
                Some(contexts) => contexts.told(keys),
                None => *contexts = Some(Contexts::new(keys)),
            }
        }
        Ok(answer)
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.inner.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.inner.probe().await
    }

    fn learns_sources(&self) -> bool {
        self.inner.learns_sources()
    }

    fn secures_media(&self) -> bool {
        self.inner.secures_media()
    }
}

struct DoorNetwork {
    inner: Arc<dyn SignalingNetwork>,
    kept: Arc<Mutex<Kept>>,
}

#[async_trait]
impl SignalingNetwork for DoorNetwork {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let inner = self.inner.bind_udp(opts).await?;
        Ok(Box::new(DoorPort { inner, kept: self.kept.clone() }))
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

struct DoorPort {
    inner: Box<dyn UdpEndpoint>,
    kept: Arc<Mutex<Kept>>,
}

impl DoorPort {
    fn party(&self) -> Option<Party> {
        self.kept.lock().unwrap().parties.get(&self.inner.local_addr()).cloned()
    }

    /// `packet` as its sender's SRTP writes it, once it has a key.
    fn read(&self, mut packet: UdpPacket) -> UdpPacket {
        if let Some(party) = self.party() {
            if let Some(contexts) = party.0.lock().unwrap().as_mut() {
                packet.raw = contexts.sealed(&packet.raw).into();
            }
        }
        packet
    }
}

#[async_trait]
impl UdpEndpoint for DoorPort {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        let Some(party) = self.party() else { return self.inner.send_to(buf, dst).await };
        let opened = party.0.lock().unwrap().as_mut().and_then(|keys| keys.opened(buf));
        match opened {
            Some(opened) => self.inner.send_to(&opened, dst).await,
            None => {
                self.kept.lock().unwrap().unopened += 1;
                Ok(())
            }
        }
    }
    async fn recv(&self) -> Option<UdpPacket> {
        self.inner.recv().await.map(|packet| self.read(packet))
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.inner.try_recv().map(|packet| self.read(packet))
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
    async fn close(&self) {
        self.inner.close().await;
    }
}
