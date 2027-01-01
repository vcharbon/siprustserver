//! The sending context.

use core::fmt;
use std::num::NonZeroU16;

use rtp_wire::{demux, Demux, RtpPacket, Ssrc};

use crate::budget::PacketsLeft;
use crate::index::Recent;
use crate::key::{fill, MasterKey, OtherKey, RekeyError};
use crate::located::{Clear, Located, ENCRYPTED, RTCP_CLEAR_LEN};
use crate::refusal::Refusal;
use crate::session::Session;
use crate::sources::Sources;
use crate::suite::Suite;
use crate::transform::RtcpTrailer;
use crate::MAX_PACKET_LEN;

/// What a sender knows of one source: the SRTP indices it spent, and the
/// next SRTCP index.
#[derive(Debug, Clone, Default)]
pub(crate) struct Sent<const WORDS: usize> {
    pub(crate) rtp: Recent<WORDS>,
    pub(crate) next_rtcp: u32,
}

/// A [`ProtectorOf`] that tells the last [`REPLAY_WINDOW`](crate::REPLAY_WINDOW)
/// indices of a source apart.
pub type Protector = ProtectorOf<16>;

/// A [`ProtectorOf`] that tells the last [`SHORT_WINDOW`](crate::SHORT_WINDOW)
/// indices of a source apart: for many sources, none of whose packets comes
/// later than that.
pub type ShortProtector = ProtectorOf<2>;

/// Protects the packets of one direction under one master key. A source takes
/// the room of `WORDS` words of 64 indices, when its first packet is protected.
///
/// An index is spent once per source (RFC 3711 §9.1, RFC 7714 §8.4). The
/// packets may be numbered by another party: one whose number was used, that
/// is a duplicate or another packet under the same number, is refused as
/// [`Refusal::Repeated`], and one too far behind to tell as
/// [`Refusal::TooOld`]. A late packet within the window, `WORDS` words, whose
/// number was not used is protected.
///
/// The highest number is believed: after a jump ahead, what goes on from
/// before it is refused until it catches up, 2^15 packets at most, 11 minutes
/// at 50 a second. A caller whose packets come from an unauthenticated side
/// checks a jump first (RFC 3550 appendix A.1), renumbers a source that starts
/// again or gives it another SSRC, and lets in no SSRC it did not expect: each
/// takes a place for good.
pub struct ProtectorOf<const WORDS: usize> {
    pub(crate) session: Session,
    pub(crate) sources: Sources<Sent<WORDS>>,
}

impl<const WORDS: usize> ProtectorOf<WORDS> {
    /// A context for `key`, of `max_sources` sources at most, each at rollover
    /// counter 0. No context ran under `key` before.
    ///
    /// It is the first of a session, or the one that starts it again once this
    /// end sends from another address or port (RFC 4568 §7.1.4). Once the peer
    /// has moved, it may have lost our rollover counters with its context: it is
    /// given a new key of ours too, in a context made here.
    pub fn new(key: MasterKey, max_sources: NonZeroU16) -> Self {
        Self { session: Session::open(&key), sources: Sources::new(max_sources) }
    }

    /// The context that follows this one under a new `key`, both ends at the
    /// addresses and ports they had. Each source goes on where it is, its
    /// rollover counter, the numbers it used and its SRTCP index with it
    /// (RFC 3711 §3.3.1, §3.4), and the packets of the new key are counted from
    /// 0. A source that used its last index stays refused.
    ///
    /// A key the session ran under, this one's or one before it, is
    /// [`RekeyError::SameKey`]; a key past the [`MAX_KEYS`](crate::MAX_KEYS)th is
    /// [`RekeyError::TooManyKeys`]: the session goes on with `new` alone, from
    /// another address or port.
    pub fn rekeyed(&self, key: MasterKey) -> Result<Self, RekeyError> {
        Ok(Self {
            session: self.session.rekeyed(&key)?,
            sources: self.sources.carried(Sent::clone),
        })
    }

    /// Takes the key this context runs under as a new description states it, with
    /// another MKI or lifetime. Those two alone change: every counter, every
    /// number used and every packet counted stays, so a lifetime already spent
    /// leaves the key used up. Another key is refused, and changes nothing.
    pub fn restated(&mut self, key: MasterKey) -> Result<(), OtherKey> {
        self.session.restated(&key)
    }

    /// Whether `key` is the one this context runs under, whatever its lifetime
    /// and MKI, told in constant time. A peer that answers with it gave back our
    /// own key, which no two directions may share (RFC 4568 §7.1.1).
    pub fn holds(&self, key: &MasterKey) -> bool {
        self.session.holds(key)
    }

    pub const fn suite(&self) -> Suite {
        self.session.suite
    }

    /// The packets the key still serves.
    pub const fn packets_left(&self) -> PacketsLeft {
        self.session.budget.left()
    }

    /// The sources that took a place, of the most the context was given.
    pub fn sources_held(&self) -> usize {
        self.sources.len()
    }

    /// Whether `ssrc` took a place, by a packet of either kind.
    pub fn knows(&self, ssrc: Ssrc) -> bool {
        self.sources.holds(ssrc)
    }

    /// The bytes protection adds to an RTP packet: the tag, and the key's MKI.
    pub fn rtp_overhead(&self) -> usize {
        self.session.rtp_overhead()
    }

    /// The bytes protection adds to an RTCP packet: the tag, the E flag and the
    /// SRTCP index, and the key's MKI.
    pub fn rtcp_overhead(&self) -> usize {
        self.session.rtcp_overhead()
    }

    /// Protects the RTP packet in the first `len` bytes of `buffer`, and
    /// answers the SRTP packet, [`rtp_overhead`](Self::rtp_overhead) bytes longer.
    pub fn protect_rtp<'b>(
        &mut self,
        buffer: &'b mut [u8],
        len: usize,
    ) -> Result<&'b [u8], Refusal> {
        let Self { session, sources } = self;
        let transform = &session.transforms.rtp;
        let packet = room(buffer, len, session.rtp_overhead())?;
        let too_short = Refusal::TooShort { len };
        let (plain, trailer) = packet.split_at_mut_checked(len).ok_or(too_short)?;
        let (tag, mki) =
            transform.split_rtp_trailer(trailer, session.mki().len()).ok_or(too_short)?;
        let read = RtpPacket::parse_opaque(plain)?;
        let (ssrc, seq, header_len) = (read.ssrc(), read.seq().get(), read.header_len());
        let (header, body) = plain.split_at_mut_checked(header_len).ok_or(too_short)?;

        session.budget.check()?;
        let window = sources.find(ssrc)?.map(|sent| sent.rtp).unwrap_or_default();
        let index = window.estimate(seq)?;
        window.check(index)?;

        session.budget.spend_rtp();
        sources.take(ssrc).rtp.take(index);
        transform.seal(&Located { ssrc, index, clear: Clear::Rtp(header) }, body, tag)?;
        fill(mki, session.mki());
        Ok(packet)
    }

    /// Protects and encrypts the RTCP packet, compound or of reduced size
    /// (RFC 5506), in the first `len` bytes of `buffer`, and answers the SRTCP
    /// packet, [`rtcp_overhead`](Self::rtcp_overhead) bytes longer. Its source is
    /// the sender of the first packet of the compound.
    pub fn protect_rtcp<'b>(
        &mut self,
        buffer: &'b mut [u8],
        len: usize,
    ) -> Result<&'b [u8], Refusal> {
        let Self { session, sources } = self;
        let transform = &session.transforms.rtcp;
        let packet = room(buffer, len, session.rtcp_overhead())?;
        let too_short = Refusal::TooShort { len };
        let (plain, trailer) = packet.split_at_mut_checked(len).ok_or(too_short)?;
        let (header, ssrc, body) = rtcp_parts(plain)?;
        let RtcpTrailer { tag, word, mki } =
            transform.split_rtcp_trailer(trailer, session.mki().len()).ok_or(too_short)?;

        session.budget.check()?;
        let index = sources.find(ssrc)?.map_or(0, |sent| sent.next_rtcp);
        if index >= ENCRYPTED {
            return Err(Refusal::KeyExhausted);
        }

        session.budget.spend_rtcp();
        sources.take(ssrc).next_rtcp = index.saturating_add(1);
        *word = (index | ENCRYPTED).to_be_bytes();
        let clear = Clear::Rtcp(header, *word);
        transform.seal(&Located { ssrc, index: index.into(), clear }, body, tag)?;
        fill(mki, session.mki());
        Ok(packet)
    }
}

impl<const WORDS: usize> fmt::Debug for ProtectorOf<WORDS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Protector")
            .field("suite", &self.session.suite)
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
