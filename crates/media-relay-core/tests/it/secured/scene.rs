//! One session under test and the far ends of its secured sides.

use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::time::Duration;

use media_relay_core::{
    Arrival, Component, Crossing, DropReason, ExpectFarError, FarAddress, FarChange, FarKeys,
    Forward, InterfaceId, MediaSessions, OurKey, Place, PortPair, RelayConfig, SessionReport, Side,
    SideSecurity, Source, Unsealed,
};
use srtp::{MasterKey, Protector, Suite, Unprotector};

use crate::support::{addr, at_ms, ALICE, BOB_STATED, FIRST_PORT, INACTIVITY, RELAY_IP, SESSION};

/// The tag of the key of ours each secured side first speaks under.
pub const TAG: u32 = 7;
const PLACES: NonZeroU16 = NonZeroU16::new(64).unwrap();
/// Room for the longest trailer of a suite.
const ROOM: usize = 20;
pub const HEADER: usize = 12;

/// The key `n` of `suite`, as no other number gives.
pub fn key(suite: Suite, n: u64) -> MasterKey {
    let mut bytes = [0x5a; 46];
    bytes[..8].copy_from_slice(&n.to_be_bytes());
    let (key, salt) = bytes.split_at(suite.key_len());
    MasterKey::new(suite, key, &salt[..suite.salt_len()]).unwrap()
}

/// 32 bytes no other `mark` gives.
pub fn payload(mark: u64) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (n, chunk) in (0_u64..).zip(bytes.chunks_mut(8)) {
        let word = (mark ^ (n << 60)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    bytes
}

/// The RTP packet of `ssrc` numbered `seq`, carrying [`payload`] of `mark`.
pub fn rtp(ssrc: u32, seq: u16, mark: u64) -> Vec<u8> {
    let mut packet = vec![0x80, 0];
    packet.extend(seq.to_be_bytes());
    packet.extend([0, 0, 0, 160]);
    packet.extend(ssrc.to_be_bytes());
    packet.extend(payload(mark));
    packet
}

/// A report of `ssrc`, its one block [`payload`] of `mark`.
pub fn rtcp(ssrc: u32, mark: u64) -> Vec<u8> {
    let mut packet = vec![0x81, 201, 0, 9];
    packet.extend(ssrc.to_be_bytes());
    packet.extend(payload(mark));
    packet
}

/// `packet` as `protector` sends it.
pub fn sealed_by(protector: &mut Protector, packet: &[u8]) -> Vec<u8> {
    let mut buffer = packet.to_vec();
    buffer.resize(packet.len() + ROOM, 0);
    let is_rtcp = (192..=223).contains(&packet[1]);
    let sealed = if is_rtcp {
        protector.protect_rtcp(&mut buffer, packet.len())
    } else {
        protector.protect_rtp(&mut buffer, packet.len())
    };
    sealed.unwrap().to_vec()
}

/// The first 16 bytes `plain`'s body was sealed with in `sealed`. Two packets
/// sealed under one key, source and index show the same ones.
pub fn keystream(plain: &[u8], sealed: &[u8], clear: usize) -> [u8; 16] {
    std::array::from_fn(|at| plain[clear + at] ^ sealed[clear + at])
}

/// The far party of a secured side: what it seals under its own key and
/// opens under the relay's.
pub struct Party {
    pub sends: Protector,
    pub opens: Unprotector,
}

impl Party {
    pub fn new(suite: Suite, own: u64, ours: u64) -> Self {
        Self {
            sends: Protector::new(key(suite, own), PLACES),
            opens: Unprotector::new(key(suite, ours), PLACES),
        }
    }

    pub fn sealed(&mut self, packet: &[u8]) -> Vec<u8> {
        sealed_by(&mut self.sends, packet)
    }

    pub fn opened(&mut self, datagram: &[u8]) -> Vec<u8> {
        let mut buffer = datagram.to_vec();
        self.opens.unprotect_rtp(&mut buffer).unwrap().to_vec()
    }
}

/// What a far end hears of a datagram: where from, where to, its bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct Heard {
    pub from: u16,
    pub to: SocketAddr,
    pub bytes: Vec<u8>,
}

/// A datagram decided and not sent yet.
pub struct Queued {
    forward: Forward,
    /// What it is in the clear.
    bytes: Vec<u8>,
}

/// Alice's side A and Bob's side B of [`SESSION`].
pub struct Scene {
    pub media: MediaSessions,
}

impl Scene {
    /// Both sides open at 0, neither stated.
    pub fn open() -> Self {
        let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 4, INACTIVITY).unwrap();
        let mut media = MediaSessions::new(config);
        media.open_side(SESSION, Side::A, pair(Side::A).on(InterfaceId::FIRST), at_ms(0));
        media.open_side(SESSION, Side::B, pair(Side::B).on(InterfaceId::FIRST), at_ms(0));
        Self { media }
    }

    /// Alice secured under `suite`, heard at [`ALICE`], and Bob in the clear at
    /// [`BOB_STATED`]; and Alice's end.
    pub fn alice_secured(suite: Suite) -> (Self, Party) {
        let mut scene = Self::open();
        scene.secure(Side::A, [(TAG, key(suite, 1))]);
        scene.state(Side::A, FarAddress::new(addr(ALICE)), TAG, &key(suite, 2), 0).unwrap();
        scene.media.expect_far(SESSION, Side::B, bob(), at_ms(0)).unwrap();
        (scene, Party::new(suite, 2, 1))
    }

    /// [`alice_secured`](Self::alice_secured), her source learned.
    pub fn alice_learned(suite: Suite) -> (Self, Party) {
        let (mut scene, party) = Self::alice_secured(suite);
        scene.state(Side::A, learned(ALICE), TAG, &key(suite, 2), 0).unwrap();
        (scene, party)
    }

    pub fn secure(&mut self, side: Side, ours: impl IntoIterator<Item = (u32, MasterKey)>) {
        let ours = ours.into_iter().map(|(tag, key)| OurKey { tag, key }).collect();
        self.media.secure(SESSION, side, SideSecurity::Secured(ours)).unwrap();
    }

    pub fn state(
        &mut self,
        side: Side,
        far: FarAddress,
        ours: u32,
        party: &MasterKey,
        ms: u64,
    ) -> Result<FarChange, ExpectFarError> {
        let keys = FarKeys { ours, party };
        self.media.expect_secured_far(SESSION, side, far, keys, at_ms(ms))
    }

    /// `datagram` decided at `side`'s `component` port.
    pub fn decided(
        &mut self,
        (side, component): (Side, Component),
        src: &str,
        datagram: &[u8],
        now: Duration,
    ) -> Result<Queued, DropReason> {
        let place = Place { session: SESSION, side, component };
        let mut room = vec![0xee; 9];
        match self.media.arrive(place, addr(src), datagram, &mut room, now) {
            Arrival::Drop(reason) => Err(reason),
            Arrival::Forward(forward) => {
                let bytes = forward.carried.bytes(datagram, &room).to_vec();
                Ok(Queued { forward, bytes })
            }
        }
    }

    /// `queued` sealed as it leaves.
    pub fn left(&mut self, queued: Queued) -> Result<Heard, Unsealed> {
        let Queued { forward: Forward { from, to, leaving, .. }, bytes } = queued;
        let mut room = vec![0xee; 9];
        let sealed = self.media.seal(leaving, &bytes, &mut room)?;
        Ok(Heard { from: from.port, to, bytes: sealed.bytes(&bytes, &room).to_vec() })
    }

    /// The RTP `datagram` of `src` at `side`, decided and sent at once.
    pub fn crosses(&mut self, side: Side, src: &str, datagram: &[u8], ms: u64) -> Heard {
        let place = Place { session: SESSION, side, component: Component::Rtp };
        let mut room = vec![0xee; 9];
        match self.media.cross(place, addr(src), datagram, &mut room, at_ms(ms)) {
            Crossing::Send { from, to, carried } => {
                Heard { from: from.port, to, bytes: carried.bytes(datagram, &room).to_vec() }
            }
            Crossing::Drop(reason) => panic!("dropped at {ms} ms: {reason:?}"),
            Crossing::Unsealed(why) => panic!("not sealed at {ms} ms: {why:?}"),
        }
    }

    /// Why the RTP `datagram` of `src` is dropped at `side`.
    pub fn refusal(&mut self, side: Side, src: &str, datagram: &[u8], ms: u64) -> DropReason {
        match self.decided((side, Component::Rtp), src, datagram, at_ms(ms)) {
            Err(reason) => reason,
            Ok(queued) => panic!("sent to {}", queued.forward.to),
        }
    }

    pub fn report(&self) -> SessionReport {
        self.media.query(SESSION).unwrap()
    }
}

pub fn pair(side: Side) -> PortPair {
    let rtp = match side {
        Side::A => FIRST_PORT,
        Side::B => FIRST_PORT + 2,
    };
    PortPair { rtp, rtcp: rtp + 1 }
}

pub fn bob() -> FarAddress {
    FarAddress::new(addr(BOB_STATED))
}

pub fn learned(at: &str) -> FarAddress {
    FarAddress::new(addr(at)).with_source(Source::Learned)
}
