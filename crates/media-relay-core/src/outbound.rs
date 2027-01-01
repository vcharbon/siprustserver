//! What leaves toward a secured side's party, sealed under one key of ours.
//!
//! Each key given for an epoch of the side is used in one context: the side's
//! first statement takes the one it names and drops the others, and no later
//! one opens another. So an index is sent once under it, whatever is stated.

use std::collections::BTreeMap;
use std::time::Duration;

use rtp_wire::{demux, Demux, RtpPacket, Ssrc};
use srtp::{Protector, Refusal, Suite};

use crate::answers::{ExpectFarError, Unsealed};
use crate::numbering::Numbering;
use crate::security::{OurKey, MAX_SOURCES};

/// The keys given for one epoch of a side, until one of them is spoken under.
#[derive(Debug)]
pub(crate) enum Outbound {
    Unused(Vec<OurKey>),
    Speaking(u32, Box<Speaker>),
}

/// The one context of a key of ours, and the numbering of each source it
/// sealed.
#[derive(Debug)]
pub(crate) struct Speaker {
    protector: Protector,
    sources: BTreeMap<Ssrc, Numbering>,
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
        let protector = Protector::new(key, MAX_SOURCES);
        *self = Self::Speaking(tag, Box::new(Speaker { protector, sources: BTreeMap::new() }));
    }

    /// Seals the datagram `room` holds, arrived at `arrived`, and answers what it
    /// is.
    pub(crate) fn seal(
        &mut self,
        room: &mut Vec<u8>,
        arrived: Duration,
    ) -> Result<Demux, Unsealed> {
        let Self::Speaking(_, speaker) = self else { return Err(Unsealed::Withdrawn) };
        let Speaker { protector, .. } = speaker.as_mut();
        let len = room.len();
        let overhead = protector.rtp_overhead().max(protector.rtcp_overhead());
        let kind = demux(room);
        room.resize(len.saturating_add(overhead), 0);
        let sealed = match kind {
            Demux::Rtp => {
                speaker.number(room, len, arrived)?;
                speaker.protector.protect_rtp(room, len)
            }
            Demux::Rtcp => speaker.protector.protect_rtcp(room, len),
            Demux::Neither => return Err(Unsealed::Malformed),
        };
        let sealed = sealed.map(<[u8]>::len).map_err(unsealed)?;
        room.truncate(sealed);
        Ok(kind)
    }
}

impl Speaker {
    /// Writes the number the RTP packet of `buffer` leaves under over its own,
    /// where the two differ.
    fn number(&mut self, buffer: &mut [u8], len: usize, arrived: Duration) -> Result<(), Unsealed> {
        let plain = buffer.get(..len).ok_or(Unsealed::Malformed)?;
        let packet = RtpPacket::parse_opaque(plain).map_err(|_| Unsealed::Malformed)?;
        let (ssrc, seq) = (packet.ssrc(), packet.seq());
        let Some(numbering) = self.sources.get_mut(&ssrc) else {
            if self.sources.len() >= usize::from(MAX_SOURCES.get()) {
                return Err(Unsealed::KeySpent);
            }
            self.sources.insert(ssrc, Numbering::starting(seq, arrived));
            return Ok(());
        };
        let sent = numbering.number(seq, arrived).ok_or(Unsealed::Unconfirmed)?;
        if sent != seq {
            let start = buffer.first_chunk_mut().ok_or(Unsealed::Malformed)?;
            let [_, _, high, low] = start;
            [*high, *low] = sent.get().to_be_bytes();
        }
        Ok(())
    }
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
