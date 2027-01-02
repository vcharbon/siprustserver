//! The receiving context.

use core::borrow::Borrow;
use core::fmt;
use std::num::NonZeroU16;

use rtp_wire::RtpPacket;

use crate::budget::PacketsLeft;
use crate::index::{first_indices, Window};
use crate::key::{MasterKey, OtherKey, RekeyError};
use crate::located::{Clear, Located, ENCRYPTED, RTCP_CLEAR_LEN};
use crate::protect::rtcp_parts;
use crate::refusal::Refusal;
use crate::session::Session;
use crate::sources::Sources;
use crate::suite::Suite;
use crate::transform::RtcpTrailer;
use crate::MAX_PACKET_LEN;

/// What a receiver knows of one source: the indices it took of each kind under
/// its key, and the highest of SRTP under the key before.
#[derive(Debug, Default)]
pub(crate) struct Received {
    pub(crate) rtp: Window,
    pub(crate) rtcp: Window,
    carried: Option<u64>,
}

impl Received {
    /// The source under a new key: its windows are empty, since no packet of
    /// the key before passes under this one.
    fn under_a_new_key(&self) -> Self {
        Self { carried: self.rtp.highest().or(self.carried), ..Self::default() }
    }

    /// The index of the packet numbered `seq`, and the other to try where the
    /// source has none under this key.
    fn indices(&self, seq: u16) -> Result<(u64, Option<u64>), Refusal> {
        if self.rtp.highest().is_none() {
            return Ok(first_indices(seq, self.carried));
        }
        let index = self.rtp.estimate(seq)?;
        self.rtp.check(index)?;
        Ok((index, None))
    }
}

/// A packet an [`Unprotector`] took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Taken {
    /// The bytes of the plain packet, at the front of the caller's buffer.
    pub len: usize,
    /// Whether its index is above every one of its kind taken of its source
    /// under the key, a source's first included. A late packet is not.
    pub newest: bool,
}

/// Unprotects the packets of one direction under one master key.
///
/// Only a packet whose tag verified changes a state: the rollover counter,
/// the replay windows, the sources held, the packets counted against the key.
/// The indices of a refused packet can come again in a good one.
///
/// A source with no packet taken since the last `rekeyed` gives its place, and
/// the rollover counter it had, to the first authentic packet of a new one when
/// every place is taken: the one silent for the most keys does.
///
/// The tag of a packet is checked at one index, or at two while its source has
/// had no SRTP packet taken under the key.
pub struct Unprotector {
    pub(crate) session: Session,
    pub(crate) sources: Sources<Received>,
}

impl Unprotector {
    /// A context for `key`, of `max_sources` sources at most, each at rollover
    /// counter 0, or 1 when its first packet taken has a number under 2^15. No
    /// context ran under `key` before.
    ///
    /// It is the first of a session, or the one that starts it again once the
    /// peer, whose key it is, sends from another address or port (RFC 4568
    /// §7.1.4).
    pub fn new(key: impl Borrow<MasterKey>, max_sources: NonZeroU16) -> Self {
        Self { session: Session::open(key.borrow()), sources: Sources::new(max_sources) }
    }

    /// The context that follows this one under a new `key`, the peer at the
    /// address and port it had. Each source goes on from the rollover counter it
    /// has here (RFC 3711 §3.3.1), or from 0 when its first packet verifies there
    /// alone; the packets of the new key are counted from 0. This context still
    /// takes what the peer sent under its own key: a refusal by one leaves the
    /// packet for the other.
    ///
    /// A key the session ran under, this one's or one before it, is
    /// [`RekeyError::SameKey`]; a key past the [`MAX_KEYS`](crate::MAX_KEYS)th is
    /// [`RekeyError::TooManyKeys`].
    pub fn rekeyed(&self, key: impl Borrow<MasterKey>) -> Result<Self, RekeyError> {
        let session = self.session.rekeyed(key.borrow())?;
        Ok(Self { session, sources: self.sources.silenced(Received::under_a_new_key) })
    }

    /// [`rekeyed`](Self::rekeyed) for a session of any number of keys, whose
    /// caller tells `key` from those before this one's
    /// ([`KeyIdentity`](crate::KeyIdentity)). This one's own is refused.
    pub fn succeeded(&self, key: impl Borrow<MasterKey>) -> Result<Self, RekeyError> {
        let session = self.session.succeeded(key.borrow())?;
        Ok(Self { session, sources: self.sources.silenced(Received::under_a_new_key) })
    }

    /// Takes the key this context runs under as a new description states it, with
    /// another MKI or lifetime. Those two alone change: every counter, every
    /// number used and every packet counted stays, so a lifetime already spent
    /// leaves the key used up. Another key is refused, and changes nothing. A
    /// packet that states the MKI before is refused from then on.
    pub fn restated(&mut self, key: impl Borrow<MasterKey>) -> Result<(), OtherKey> {
        self.session.restated(key.borrow())
    }

    /// Whether `key` is the one this context runs under, whatever its lifetime
    /// and MKI, told in constant time. A description that repeats the key keeps
    /// the context, and [`restated`](Self::restated) takes what it changes.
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

    /// The sources that took a place, of the most the context was given, those
    /// silent since a key before among them.
    pub fn sources_held(&self) -> usize {
        self.sources.len()
    }

    /// Unprotects the SRTP packet `packet` in place, and answers the RTP
    /// packet at its front. Its padding, if any, is not read.
    pub fn unprotect_rtp<'b>(&mut self, packet: &'b mut [u8]) -> Result<&'b [u8], Refusal> {
        let Taken { len, .. } = self.take_rtp(packet)?;
        packet.get(..len).ok_or(Refusal::TooShort { len })
    }

    /// [`unprotect_rtp`](Self::unprotect_rtp), answering what was taken: the
    /// RTP packet is left at the front of `packet`.
    pub fn take_rtp(&mut self, packet: &mut [u8]) -> Result<Taken, Refusal> {
        let Self { session, sources } = self;
        let transform = &session.transforms.rtp;
        let (plain_len, too_short) = plain_len(packet, session.rtp_overhead())?;
        let (front, trailer) = packet.split_at_mut_checked(plain_len).ok_or(too_short)?;
        let (tag, mki) =
            transform.split_rtp_trailer(trailer, session.mki().len()).ok_or(too_short)?;
        let read = RtpPacket::parse_opaque(front)?;
        let (ssrc, seq, header_len) = (read.ssrc(), read.seq().get(), read.header_len());
        let (header, body) = front.split_at_mut_checked(header_len).ok_or(too_short)?;

        session.check_mki(mki)?;
        session.budget.check()?;
        let source = sources.find(ssrc)?;
        let highest = source.and_then(|received| received.rtp.highest());
        let (first, other) = match source {
            Some(received) => received.indices(seq)?,
            None => first_indices(seq, None),
        };
        let clear = Clear::Rtp(header);
        let mut index = first;
        let mut opened = transform.open(&Located { ssrc, index, clear }, body, tag);
        if let (Err(Refusal::AuthenticationFailed), Some(other)) = (opened, other) {
            index = other;
            opened = transform.open(&Located { ssrc, index, clear }, body, tag);
        }
        opened?;

        session.budget.spend_rtp();
        let newest = highest.is_none_or(|highest| index > highest);
        sources.take(ssrc).rtp.take(index);
        Ok(Taken { len: plain_len, newest })
    }

    /// Unprotects the SRTCP packet `packet` in place, and answers the RTCP
    /// packet at its front. One sent unencrypted is refused, authentic or not.
    pub fn unprotect_rtcp<'b>(&mut self, packet: &'b mut [u8]) -> Result<&'b [u8], Refusal> {
        let Taken { len, .. } = self.take_rtcp(packet)?;
        packet.get(..len).ok_or(Refusal::TooShort { len })
    }

    /// [`unprotect_rtcp`](Self::unprotect_rtcp), answering what was taken: the
    /// RTCP packet is left at the front of `packet`.
    pub fn take_rtcp(&mut self, packet: &mut [u8]) -> Result<Taken, Refusal> {
        let Self { session, sources } = self;
        let transform = &session.transforms.rtcp;
        let (plain_len, too_short) = plain_len(packet, session.rtcp_overhead())?;
        if plain_len < RTCP_CLEAR_LEN {
            return Err(too_short);
        }
        let (front, trailer) = packet.split_at_mut_checked(plain_len).ok_or(too_short)?;
        let (header, ssrc, body) = rtcp_parts(front)?;
        let RtcpTrailer { tag, word, mki } =
            transform.split_rtcp_trailer(trailer, session.mki().len()).ok_or(too_short)?;
        session.check_mki(mki)?;
        let stated = u32::from_be_bytes(*word);
        if stated & ENCRYPTED == 0 {
            return Err(Refusal::Unencrypted);
        }
        let index = u64::from(stated & !ENCRYPTED);

        session.budget.check()?;
        let window = sources.find(ssrc)?.map(|received| received.rtcp).unwrap_or_default();
        window.check(index)?;
        transform.open(&Located { ssrc, index, clear: Clear::Rtcp(header, *word) }, body, tag)?;

        session.budget.spend_rtcp();
        let newest = window.highest().is_none_or(|highest| index > highest);
        sources.take(ssrc).rtcp.take(index);
        Ok(Taken { len: plain_len, newest })
    }
}

impl fmt::Debug for Unprotector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unprotector")
            .field("suite", &self.session.suite)
            .field("sources", &self.sources.len())
            .finish_non_exhaustive()
    }
}

/// The bytes of `packet` before its `overhead`, and the refusal of a packet
/// too short for what it must hold.
fn plain_len(packet: &[u8], overhead: usize) -> Result<(usize, Refusal), Refusal> {
    let len = packet.len();
    if len > MAX_PACKET_LEN {
        return Err(Refusal::TooLong { len });
    }
    let too_short = Refusal::TooShort { len };
    Ok((len.checked_sub(overhead).ok_or(too_short)?, too_short))
}
