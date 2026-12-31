//! A party's media secured by SRTP (RFC 3711) below its player: a
//! [`SecuredEndpoint`] protects what its owner sends and unprotects what it
//! receives, under the contexts of a [`SecuredMedia`].

use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use lock_poison::Recoveries;
use rtp_wire::{demux, Demux};
use sip_net::types::{SendError, SocketBuffers, UdpEndpointCounters, UdpPacket};
use sip_net::UdpEndpoint;
use srtp::{MasterKey, Protector, Refusal, RekeyError, Unprotector};

/// The named lock of a party's contexts.
static LOCKS: Recoveries<1> = Recoveries::new(["rtp_player_secured"]);

/// The sources one context holds.
const MAX_SOURCES: NonZeroU16 = NonZeroU16::MIN.saturating_add(31);

/// What the endpoints of one party's media did with its packets, RTP and RTCP
/// together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecuredCounts {
    /// The packets protected and handed to the network.
    pub protected: u64,
    /// The packets not sent, for want of a key or refused by the context. The
    /// sender is answered an error.
    pub not_protected: u64,
    /// The packets that verified under the key heard now.
    pub opened: u64,
    /// The packets that verified under the key heard before it alone.
    pub opened_by_key_before: u64,
    /// The packets that verified under no key, those sent plain among them.
    pub refused: u64,
    /// The packets refused as taken before, or too old to tell.
    pub replayed: u64,
}

/// The SRTP contexts of one party's media, one per direction, shared by its
/// RTP and its RTCP endpoint and by the test that changes their keys. Its
/// party has no key at first: it sends nothing and hears nothing until it is
/// given one.
#[derive(Clone, Default)]
pub struct SecuredMedia(Arc<Mutex<Contexts>>);

#[derive(Default)]
struct Contexts {
    sends: Option<Protector>,
    hears: Option<Unprotector>,
    heard_before: Option<Unprotector>,
    counts: SecuredCounts,
}

impl SecuredMedia {
    /// A party with no key yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sends under `key` from now on, the address and port unchanged: the
    /// rollover counters go on (RFC 3711 §3.3.1). A key it sent under before
    /// is refused, and changes nothing.
    pub fn send_under(&self, key: MasterKey) -> Result<(), RekeyError> {
        let mut contexts = self.contexts();
        let next = match &contexts.sends {
            Some(sends) => sends.rekeyed(key)?,
            None => Protector::new(key, MAX_SOURCES),
        };
        contexts.sends = Some(next);
        Ok(())
    }

    /// Sends under `key` from now on as a party that moved (RFC 4568 §7.1.4):
    /// each source starts again at rollover counter 0.
    pub fn send_anew(&self, key: MasterKey) {
        self.contexts().sends = Some(Protector::new(key, MAX_SOURCES));
    }

    /// Hears `key` from now on, the peer's address and port unchanged, and
    /// what still arrives under the key before it. A key it heard before is
    /// refused, and changes nothing.
    pub fn hear_under(&self, key: MasterKey) -> Result<(), RekeyError> {
        let mut contexts = self.contexts();
        let next = match &contexts.hears {
            Some(hears) => hears.rekeyed(key)?,
            None => Unprotector::new(key, MAX_SOURCES),
        };
        contexts.heard_before = contexts.hears.replace(next);
        Ok(())
    }

    /// Hears `key` from now on as that of a peer whose rollover counters start
    /// again at 0, and what still arrives under the key before it.
    pub fn hear_anew(&self, key: MasterKey) {
        let mut contexts = self.contexts();
        contexts.heard_before = contexts.hears.replace(Unprotector::new(key, MAX_SOURCES));
    }

    /// What its endpoints did so far.
    pub fn counts(&self) -> SecuredCounts {
        self.contexts().counts
    }

    /// `endpoint` as this party's, its RTP or its RTCP one.
    pub fn secure(&self, endpoint: Box<dyn UdpEndpoint>) -> SecuredEndpoint {
        SecuredEndpoint { inner: endpoint, media: self.clone() }
    }

    /// `packet` protected, `None` where no packet may leave for it.
    fn protect(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let mut contexts = self.contexts();
        let protected = contexts.sends.as_mut().and_then(|sends| protected(sends, packet));
        match protected {
            Some(_) => contexts.counts.protected += 1,
            None => contexts.counts.not_protected += 1,
        }
        protected
    }

    /// `packet` as its owner reads it: unprotected, or `None` for one that
    /// does not verify.
    fn open(&self, packet: UdpPacket) -> Option<UdpPacket> {
        let mut contexts = self.contexts();
        let Contexts { hears, heard_before, counts, .. } = &mut *contexts;
        let mut replayed = false;
        let mut open = |context: &mut Option<Unprotector>| {
            let context = context.as_mut()?;
            opened(context, &packet.raw)
                .inspect_err(|refusal| {
                    replayed |= matches!(refusal, Refusal::Repeated | Refusal::TooOld);
                })
                .ok()
        };
        let plain = match open(hears) {
            Some(plain) => {
                counts.opened += 1;
                Some(plain)
            }
            None => open(heard_before).inspect(|_| counts.opened_by_key_before += 1),
        };
        match plain {
            Some(plain) => Some(UdpPacket { raw: plain.into(), parsed: None, ..packet }),
            None => {
                counts.replayed += u64::from(replayed);
                counts.refused += u64::from(!replayed);
                None
            }
        }
    }

    fn contexts(&self) -> MutexGuard<'_, Contexts> {
        LOCKS.mutex(&self.0, "rtp_player_secured")
    }
}

/// The RTP or RTCP `packet` protected by `sends`, `None` for what is neither
/// and for one the context refuses.
fn protected(sends: &mut Protector, packet: &[u8]) -> Option<Vec<u8>> {
    let len = packet.len();
    let room = |overhead: usize| {
        let mut buffer = packet.to_vec();
        buffer.resize(len.saturating_add(overhead), 0);
        buffer
    };
    let (mut buffer, protected) = match demux(packet) {
        Demux::Rtp => {
            let mut buffer = room(sends.rtp_overhead());
            let protected = sends.protect_rtp(&mut buffer, len).map(<[u8]>::len);
            (buffer, protected)
        }
        Demux::Rtcp => {
            let mut buffer = room(sends.rtcp_overhead());
            let protected = sends.protect_rtcp(&mut buffer, len).map(<[u8]>::len);
            (buffer, protected)
        }
        Demux::Neither => return None,
    };
    buffer.truncate(protected.ok()?);
    Some(buffer)
}

/// The SRTP or SRTCP `packet` opened by `hears`.
fn opened(hears: &mut Unprotector, packet: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut buffer = packet.to_vec();
    let opened = match demux(packet) {
        Demux::Rtcp => hears.unprotect_rtcp(&mut buffer),
        Demux::Rtp | Demux::Neither => hears.unprotect_rtp(&mut buffer),
    };
    let len = opened?.len();
    buffer.truncate(len);
    Ok(buffer)
}

/// One endpoint of a party whose media is secured. Its owner sends and
/// receives plain RTP and RTCP; what crosses the endpoint below is SRTP and
/// SRTCP. A packet that does not verify is counted and never delivered.
///
/// It has no delivery tap to give: a recording above it records an arrival as
/// its owner reads it, plain. The packets queued and not read, and the
/// counters, are those of the endpoint below.
pub struct SecuredEndpoint {
    inner: Box<dyn UdpEndpoint>,
    media: SecuredMedia,
}

#[async_trait]
impl UdpEndpoint for SecuredEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        let Some(protected) = self.media.protect(buf) else {
            return Err(SendError::stated("SRTP: no key, or a packet its context refuses"));
        };
        self.inner.send_to(&protected, dst).await
    }

    async fn recv(&self) -> Option<UdpPacket> {
        loop {
            let packet = self.inner.recv().await?;
            if let Some(plain) = self.media.open(packet) {
                return Some(plain);
            }
        }
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        std::iter::from_fn(|| self.inner.try_recv()).find_map(|packet| self.media.open(packet))
    }

    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.inner.peek_queued()
    }

    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    fn egress_local_addr(&self, dst: SocketAddr) -> SocketAddr {
        self.inner.egress_local_addr(dst)
    }

    fn queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }

    fn queue_wait(&self) -> Duration {
        self.inner.queue_wait()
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

    fn socket_buffers(&self) -> Option<SocketBuffers> {
        self.inner.socket_buffers()
    }

    async fn close(&self) {
        self.inner.close().await
    }
}
