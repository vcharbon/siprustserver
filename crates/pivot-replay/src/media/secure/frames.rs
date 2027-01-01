//! What a leg's player puts in a packet, by which one in clear is told from
//! one under SRTP: a tag leaves no whole packet of the codec. Pure.

use media_harness::player::Codec;
use srtp::Suite;

use crate::media::plan::DEFAULT_PTIME_MS;

/// The octets of an RFC 4733 event.
const EVENT: usize = 4;
/// Those of 10 ms, RFC 3551 §4.5.14 and §4.5.6.
const G711_10_MS: usize = 80;
const G729_10_MS: usize = 10;

/// The packets of a player, by their packet time.
#[derive(Debug, Clone, Copy)]
pub(super) struct Frames {
    ptime_ms: usize,
}

impl Default for Frames {
    fn default() -> Self {
        Self::of(DEFAULT_PTIME_MS)
    }
}

impl Frames {
    pub(super) fn of(ptime_ms: u16) -> Self {
        Self { ptime_ms: ptime_ms.into() }
    }

    /// Whether `len` octets of the payload type `pt` are audio in clear.
    /// G.711 is any whole 10 ms of it, whose length no tag leaves so. A frame
    /// of G.729 is as long as the shortest tag: it is the player's own packet
    /// time, as is G.711 at one of no whole 10 ms.
    pub(super) fn are_audio(self, pt: u8, len: usize) -> bool {
        let own = |of_10_ms: usize| self.ptime_ms.saturating_mul(of_10_ms) / 10;
        let is_g729 = Codec::playing_payload_number(pt) == Some(Codec::G729Opaque);
        let own = own(if is_g729 { G729_10_MS } else { G711_10_MS });
        let is_whole = !is_g729 && own.is_multiple_of(G711_10_MS);
        len > 0 && (len == own || (is_whole && len.is_multiple_of(G711_10_MS)))
    }

    /// Whether `len` octets of the payload type `pt` are audio or an event in
    /// clear.
    pub(super) fn are_clear(self, pt: u8, len: usize) -> bool {
        len == EVENT || self.are_audio(pt, len)
    }

    /// Whether they are audio and the tag of a suite.
    pub(super) fn are_protected(self, pt: u8, len: usize) -> bool {
        let plain = |suite: Suite| len.checked_sub(suite.rtp_overhead());
        Suite::ALL.into_iter().filter_map(plain).any(|plain| self.are_audio(pt, plain))
    }
}
