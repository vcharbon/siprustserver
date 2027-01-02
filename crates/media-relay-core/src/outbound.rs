//! What leaves toward a secured side's party, sealed under one key of ours.
//!
//! Each key given for an epoch of the side is used in one context: the side's
//! first statement takes the one it names and drops the others, and no later
//! one opens another. So an index is sent once under it, whatever is stated.
//!
//! A source takes a place under the key when its first datagram is sealed, for
//! as long as the key lives: forgotten, its indices would be used again. What
//! arrives in the clear can name any source, so the places are shared out:
//! [`PARTY_SOURCES`] to each party that faces the side
//! ([`Facing`](crate::facing::Facing)), [`SENT_SOURCES`] in all. Past either a
//! new source is not sent, and those that have a place go on. So no party
//! takes the places of the one after it, but one that fills its own at each of
//! sixteen addresses spends the key's.

use std::collections::BTreeMap;
use std::num::NonZeroU16;
use std::time::Duration;

use rtp_wire::{demux, Demux, RtpPacket, Seq, Ssrc};
use srtp::{Refusal, ShortProtector, Suite};

use crate::answers::{ExpectFarError, Unsealed};
use crate::numbering::Numbering;
use crate::security::OurKey;

/// The sources one key of ours seals for: provisional. All of them take 640 KiB
/// at most, each its part when it is first sealed.
pub const SENT_SOURCES: NonZeroU16 = match NonZeroU16::new(4_096) {
    Some(sources) => sources,
    None => NonZeroU16::MIN,
};

/// The sources one party has sealed under one key of ours for the other:
/// provisional.
pub const PARTY_SOURCES: usize = 256;

/// The keys given for one epoch of a side, until one of them is spoken under.
#[derive(Debug)]
pub(crate) enum Outbound {
    Unused(Vec<OurKey>),
    Speaking(u32, Box<Speaker>),
}

/// The one context of a key of ours, the numbering of each source whose RTP it
/// sealed, and the places of the party that faces the side.
#[derive(Debug)]
pub(crate) struct Speaker {
    protector: ShortProtector,
    numberings: BTreeMap<Ssrc, Numbering>,
    share: Share,
}

/// The places taken by the sources of `party`, the latest that had a new one.
#[derive(Debug, Default)]
struct Share {
    party: u64,
    taken: usize,
}

/// What of a datagram its sealing reads: when it arrived, and which party's it
/// is ([`Facing`](crate::facing::Facing)).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Said {
    pub(crate) arrived: Duration,
    pub(crate) party: u64,
}

impl Outbound {
    pub(crate) fn holding(ours: Vec<OurKey>) -> Self {
        Self::Unused(ours)
    }

    /// Whether the side may speak under the key of `tag`, its party under one of
    /// `suite`.
    pub(crate) fn serves(&self, tag: u32, suite: Suite) -> Result<(), ExpectFarError> {
        let named = match self {
            Self::Unused(ours) => {
                ours.iter().find(|ours| ours.tag == tag).map(|ours| ours.key.suite())
            }
            Self::Speaking(spoken, speaker) => (*spoken == tag).then(|| speaker.protector.suite()),
        };
        match named {
            None => Err(ExpectFarError::UnknownKey(tag)),
            Some(own) if own != suite => Err(ExpectFarError::OtherSuite),
            Some(_) => Ok(()),
        }
    }

    /// Speaks under the key of `tag`, which [`serves`](Self::serves) let in,
    /// going on where it does already.
    pub(crate) fn speak(&mut self, tag: u32) {
        let Self::Unused(ours) = self else { return };
        let named = std::mem::take(ours).into_iter().find(|ours| ours.tag == tag);
        let Some(OurKey { key, .. }) = named else { return };
        let protector = ShortProtector::new(key, SENT_SOURCES);
        let (numberings, share) = (BTreeMap::new(), Share::default());
        *self = Self::Speaking(tag, Box::new(Speaker { protector, numberings, share }));
    }

    /// Seals the datagram `room` holds, `said` as it arrived, and answers what it
    /// is.
    pub(crate) fn seal(&mut self, room: &mut Vec<u8>, said: Said) -> Result<Demux, Unsealed> {
        match self {
            Self::Speaking(_, speaker) => speaker.seal(room, said),
            Self::Unused(_) => Err(Unsealed::Withdrawn),
        }
    }
}

impl Speaker {
    fn seal(&mut self, room: &mut Vec<u8>, said: Said) -> Result<Demux, Unsealed> {
        let len = room.len();
        let kind = demux(room);
        let (ssrc, first) = match kind {
            Demux::Rtp => {
                let packet = RtpPacket::parse_opaque(room).map_err(|_| Unsealed::Malformed)?;
                let (ssrc, seq) = (packet.ssrc(), packet.seq());
                (ssrc, (!self.numberings.contains_key(&ssrc)).then_some(seq))
            }
            Demux::Rtcp => (reporter(room).ok_or(Unsealed::Malformed)?, None),
            Demux::Neither => return Err(Unsealed::Malformed),
        };
        let is_new = !self.protector.knows(ssrc);
        if is_new && !self.share.has_place(said.party) {
            return Err(Unsealed::KeySpent);
        }
        let overhead = self.protector.rtp_overhead().max(self.protector.rtcp_overhead());
        room.resize(len.saturating_add(overhead), 0);
        let sealed = if kind == Demux::Rtp {
            self.number(room, ssrc, said.arrived)?;
            self.protector.protect_rtp(room, len)
        } else {
            self.protector.protect_rtcp(room, len)
        };
        let sealed = sealed.map(<[u8]>::len).map_err(unsealed)?;
        room.truncate(sealed);
        if is_new {
            self.share.taken = self.share.taken.saturating_add(1);
        }
        if let Some(seq) = first {
            self.numberings.insert(ssrc, Numbering::starting(seq, said.arrived));
        }
        Ok(kind)
    }

    /// Writes the number the whole RTP packet of `ssrc` in `buffer` leaves under
    /// over its own, where the two differ. The first of its source keeps its own.
    fn number(&mut self, buffer: &mut [u8], ssrc: Ssrc, at: Duration) -> Result<(), Unsealed> {
        let Some(numbering) = self.numberings.get_mut(&ssrc) else { return Ok(()) };
        let [_, _, high, low] = buffer.first_chunk_mut().ok_or(Unsealed::Malformed)?;
        let seq = Seq::new(u16::from_be_bytes([*high, *low]));
        let sent = numbering.number(seq, at).ok_or(Unsealed::Unconfirmed)?;
        [*high, *low] = sent.get().to_be_bytes();
        Ok(())
    }
}

impl Share {
    /// Whether a new source of `party` may take a place. The sources of a party
    /// before the latest take none.
    fn has_place(&mut self, party: u64) -> bool {
        if party > self.party {
            *self = Self { party, taken: 0 };
        }
        party == self.party && self.taken < PARTY_SOURCES
    }
}

/// The sender of the first packet of an RTCP compound.
fn reporter(compound: &[u8]) -> Option<Ssrc> {
    let [_, _, _, _, ssrc @ ..] = *compound.first_chunk::<8>()?;
    Some(Ssrc::new(u32::from_be_bytes(ssrc)))
}

const fn unsealed(refusal: Refusal) -> Unsealed {
    match refusal {
        Refusal::Repeated | Refusal::TooOld => Unsealed::Repeated,
        Refusal::TooManySources | Refusal::KeyExhausted => Unsealed::KeySpent,
        Refusal::TooShort { .. }
        | Refusal::TooLong { .. }
        | Refusal::BufferTooSmall { .. }
        | Refusal::Header(_)
        | Refusal::NotRtcp
        | Refusal::Unencrypted
        | Refusal::OtherMki
        | Refusal::AuthenticationFailed => Unsealed::Malformed,
    }
}
