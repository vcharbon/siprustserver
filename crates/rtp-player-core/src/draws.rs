//! The seeded generator of a stream's random values: the SSRC and the first
//! sequence number and timestamp of each numbering (RFC 3550 §5.1, §8.1).
//! SplitMix64: one 64-bit state, any seed including zero, the same sequence
//! on every platform.

use crate::bits::{high16, high32};

/// The values drawn from one seed, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Draws {
    state: u64,
}

impl Draws {
    pub(crate) const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// The next 64 bits of the sequence.
    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// The high 32 bits of the next draw.
    pub(crate) fn next_u32(&mut self) -> u32 {
        high32(self.next_u64())
    }

    /// The high 16 bits of the next draw.
    pub(crate) fn next_u16(&mut self) -> u16 {
        high16(self.next_u64())
    }
}
