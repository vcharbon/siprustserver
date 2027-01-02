//! The quadrature mirror filters between 16 kHz and the two sub-bands at
//! 8 kHz (ITU-T G.722 §5.2).
//!
//! The Recommendation's signals have 15 bits and samples here 16: the lowest
//! bit of a sample counts in the sum of [`Split`], and [`Join`] gives one.

use crate::line::{saturated, Line};

/// The coefficients H0, H2 to H22 of Table 11, scaled by 2^13; H23, H21 to
/// H1 are the same.
const TAPS: [i16; 12] = [3, -11, 12, 32, -210, 951, 3_876, -805, 362, -156, 53, -11];

const MIRRORED: [i16; 12] = [-11, 53, -156, 362, -805, 3_876, 951, -210, 32, 12, -11, 3];

/// A signal of the sub-bands held to 15 bits (LIMIT).
pub(super) fn limited(signal: i16) -> i16 {
    signal.clamp(-16_384, 16_383)
}

/// The transmit filter: a pair of samples in, one of each sub-band out.
#[derive(Debug, Clone)]
pub(super) struct Split {
    newest: Line<12>,
    older: Line<12>,
}

impl Split {
    pub(super) const fn new() -> Self {
        Self { newest: Line::silent(), older: Line::silent() }
    }

    /// The low and the high sub-band's sample of a pair, the earlier first.
    pub(super) fn split(&mut self, [earlier, later]: [i16; 2]) -> [i16; 2] {
        self.older.push(earlier);
        self.newest.push(later);
        let (even, odd) = (self.newest.weighed(&TAPS), self.older.weighed(&MIRRORED));
        [even.wrapping_add(odd), even.wrapping_sub(odd)].map(|sum| limited(saturated(sum >> 14)))
    }
}

/// The receive filter: one sample of each sub-band in, a pair out.
#[derive(Debug, Clone)]
pub(super) struct Join {
    differences: Line<12>,
    sums: Line<12>,
}

impl Join {
    pub(super) const fn new() -> Self {
        Self { differences: Line::silent(), sums: Line::silent() }
    }

    /// The pair of samples of the sub-bands' `low` and `high`, each held to
    /// 15 bits.
    pub(super) fn join(&mut self, low: i16, high: i16) -> [i16; 2] {
        self.differences.push(low.saturating_sub(high));
        self.sums.push(low.saturating_add(high));
        [self.differences.weighed(&TAPS), self.sums.weighed(&MIRRORED)]
            .map(|sum| saturated(sum >> 11))
    }
}
