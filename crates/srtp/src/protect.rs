//! The sending context.

use core::fmt;
use std::num::NonZeroU16;

use rtp_wire::{demux, Demux, RtpPacket, Ssrc};

use crate::budget::Budget;
use crate::index::Window;
use crate::key::MasterKey;
use crate::located::{Clear, Located, ENCRYPTED, RTCP_CLEAR_LEN};
use crate::refusal::Refusal;
use crate::sources::Sources;
use crate::suite::Suite;
use crate::transform::Transforms;
use crate::MAX_PACKET_LEN;

/// What a sender knows of one source: the SRTP indices it spent, and the
/// next SRTCP index.
#[derive(Debug, Default)]
pub(crate) struct Sent {
    pub(crate) rtp: Window,
    pub(crate) next_rtcp: u32,
}

/// Protects the packets of one direction under one master key.
///
/// An index is spent once per source (RFC 3711 §9.1, RFC 7714 §8.4). The
/// packets may be numbered by another party: one whose number was used, that
/// is a duplicate or another packet under the same number, is refused as
/// [`Refusal::Repeated`], and one too far behind to tell as
/// [`Refusal::TooOld`]. A late packet within [`REPLAY_WINDOW`] whose number
/// was not used is protected.
///
/// [`REPLAY_WINDOW`]: crate::REPLAY_WINDOW
pub struct Protector {
    suite: Suite,
    transforms: Transforms,
    pub(crate) sources: Sources<Sent>,
    pub(crate) budget: Budget,
}

impl Protector {
    /// A context for `key`, of `max_sources` sources at most.
    pub fn new(key: MasterKey, max_sources: NonZeroU16) -> Self {
        Self {
            suite: key.suite(),
            transforms: Transforms::derive(&key),
            sources: Sources::new(max_sources),
            budget: Budget::new(key.lifetime()),
        }
    }

    pub const fn suite(&self) -> Suite {
        self.suite
    }

    /// Protects the RTP packet in the first `len` bytes of `buffer`, and
    /// answers the SRTP packet, [`Suite::rtp_overhead`] bytes longer.
    pub fn protect_rtp<'b>(
        &mut self,
        buffer: &'b mut [u8],
        len: usize,
    ) -> Result<&'b [u8], Refusal> {
        let transform = &self.transforms.rtp;
        let packet = room(buffer, len, self.suite.rtp_overhead())?;
        let too_short = Refusal::TooShort { len };
        let (plain, tag) = packet.split_at_mut_checked(len).ok_or(too_short)?;
        let read = RtpPacket::parse_opaque(plain)?;
        let (ssrc, seq, header_len) = (read.ssrc(), read.seq().get(), read.header_len());
        let (header, body) = plain.split_at_mut_checked(header_len).ok_or(too_short)?;

        self.budget.check()?;
        let window = self.sources.find(ssrc)?.map(|sent| sent.rtp).unwrap_or_default();
        let index = window.estimate(seq)?;
        window.check(index)?;

        self.budget.spend_rtp();
        self.sources.take(ssrc).rtp.take(index);
        transform.seal(&Located { ssrc, index, clear: Clear::Rtp(header) }, body, tag)?;
        Ok(packet)
    }

    /// Protects and encrypts the RTCP packet, compound or of reduced size
    /// (RFC 5506), in the first `len` bytes of `buffer`, and answers the SRTCP
    /// packet, [`Suite::rtcp_overhead`] bytes longer. Its source is the sender
    /// of the first packet of the compound.
    pub fn protect_rtcp<'b>(
        &mut self,
        buffer: &'b mut [u8],
        len: usize,
    ) -> Result<&'b [u8], Refusal> {
        let transform = &self.transforms.rtcp;
        let packet = room(buffer, len, self.suite.rtcp_overhead())?;
        let too_short = Refusal::TooShort { len };
        let (plain, trailer) = packet.split_at_mut_checked(len).ok_or(too_short)?;
        let (header, ssrc, body) = rtcp_parts(plain)?;
        let (tag, word) = transform.split_trailer(trailer).ok_or(too_short)?;

        self.budget.check()?;
        let index = self.sources.find(ssrc)?.map_or(0, |sent| sent.next_rtcp);
        if index >= ENCRYPTED {
            return Err(Refusal::KeyExhausted);
        }

        self.budget.spend_rtcp();
        self.sources.take(ssrc).next_rtcp = index.saturating_add(1);
        *word = (index | ENCRYPTED).to_be_bytes();
        let clear = Clear::Rtcp(header, *word);
        transform.seal(&Located { ssrc, index: index.into(), clear }, body, tag)?;
        Ok(packet)
    }
}

impl fmt::Debug for Protector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Protector")
            .field("suite", &self.suite)
            .field("sources", &self.sources.len())
            .finish_non_exhaustive()
    }
}

/// The bytes of `buffer` the packet of `len` bytes takes once `overhead` is
/// added.
fn room(buffer: &mut [u8], len: usize, overhead: usize) -> Result<&mut [u8], Refusal> {
    let needed = len.saturating_add(overhead);
    if needed > MAX_PACKET_LEN {
        return Err(Refusal::TooLong { len: needed });
    }
    buffer.get_mut(..needed).ok_or(Refusal::BufferTooSmall { needed })
}

/// The clear bytes, the sender and the body to encrypt of an RTCP packet.
pub(crate) fn rtcp_parts(
    packet: &mut [u8],
) -> Result<(&[u8; RTCP_CLEAR_LEN], Ssrc, &mut [u8]), Refusal> {
    let len = packet.len();
    if len < RTCP_CLEAR_LEN {
        return Err(Refusal::TooShort { len });
    }
    if demux(packet) != Demux::Rtcp {
        return Err(Refusal::NotRtcp);
    }
    let (header, body) = packet.split_first_chunk_mut().ok_or(Refusal::TooShort { len })?;
    let [_, _, _, _, s0, s1, s2, s3] = *header;
    Ok((header, Ssrc::new(u32::from_be_bytes([s0, s1, s2, s3])), body))
}
