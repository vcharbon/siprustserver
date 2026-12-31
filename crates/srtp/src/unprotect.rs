//! The receiving context.

use core::fmt;
use std::num::NonZeroU16;

use rtp_wire::RtpPacket;

use crate::budget::Budget;
use crate::index::Window;
use crate::key::MasterKey;
use crate::located::{Clear, Located, ENCRYPTED, RTCP_CLEAR_LEN};
use crate::protect::rtcp_parts;
use crate::refusal::Refusal;
use crate::sources::Sources;
use crate::suite::Suite;
use crate::transform::Transforms;
use crate::MAX_PACKET_LEN;

/// What a receiver knows of one source: the indices it took of each kind.
#[derive(Debug, Default)]
pub(crate) struct Received {
    pub(crate) rtp: Window,
    pub(crate) rtcp: Window,
}

/// Unprotects the packets of one direction under one master key.
///
/// Only a packet whose tag verified changes a state: the rollover counter,
/// the replay windows, the sources held, the packets counted against the key.
/// The indices of a refused packet can come again in a good one.
pub struct Unprotector {
    suite: Suite,
    transforms: Transforms,
    pub(crate) sources: Sources<Received>,
    pub(crate) budget: Budget,
}

impl Unprotector {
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

    /// Unprotects the SRTP packet `packet` in place, and answers the RTP
    /// packet at its front. Its padding, if any, is not read.
    pub fn unprotect_rtp<'b>(&mut self, packet: &'b mut [u8]) -> Result<&'b [u8], Refusal> {
        let transform = &self.transforms.rtp;
        let (plain_len, too_short) = plain_len(packet, self.suite.rtp_overhead())?;
        let (front, tag) = packet.split_at_mut_checked(plain_len).ok_or(too_short)?;
        let read = RtpPacket::parse_opaque(front)?;
        let (ssrc, seq, header_len) = (read.ssrc(), read.seq().get(), read.header_len());
        let (header, body) = front.split_at_mut_checked(header_len).ok_or(too_short)?;

        self.budget.check()?;
        let window = self.sources.find(ssrc)?.map(|received| received.rtp).unwrap_or_default();
        let index = window.estimate(seq)?;
        window.check(index)?;
        transform.open(&Located { ssrc, index, clear: Clear::Rtp(header) }, body, tag)?;

        self.budget.spend_rtp();
        self.sources.take(ssrc).rtp.take(index);
        Ok(front)
    }

    /// Unprotects the SRTCP packet `packet` in place, and answers the RTCP
    /// packet at its front. One sent unencrypted is refused, authentic or not.
    pub fn unprotect_rtcp<'b>(&mut self, packet: &'b mut [u8]) -> Result<&'b [u8], Refusal> {
        let transform = &self.transforms.rtcp;
        let (plain_len, too_short) = plain_len(packet, self.suite.rtcp_overhead())?;
        if plain_len < RTCP_CLEAR_LEN {
            return Err(too_short);
        }
        let (front, trailer) = packet.split_at_mut_checked(plain_len).ok_or(too_short)?;
        let (header, ssrc, body) = rtcp_parts(front)?;
        let (tag, word) = transform.split_trailer(trailer).ok_or(too_short)?;
        let stated = u32::from_be_bytes(*word);
        if stated & ENCRYPTED == 0 {
            return Err(Refusal::Unencrypted);
        }
        let index = u64::from(stated & !ENCRYPTED);

        self.budget.check()?;
        let window = self.sources.find(ssrc)?.map(|received| received.rtcp).unwrap_or_default();
        window.check(index)?;
        transform.open(&Located { ssrc, index, clear: Clear::Rtcp(header, *word) }, body, tag)?;

        self.budget.spend_rtcp();
        self.sources.take(ssrc).rtcp.take(index);
        Ok(front)
    }
}

impl fmt::Debug for Unprotector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unprotector")
            .field("suite", &self.suite)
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
