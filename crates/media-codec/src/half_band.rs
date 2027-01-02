//! The change of sampling rate between 16 and 8 kHz: one linear-phase
//! half-band filter of 47 taps, flat within 0.01 dB to 3.4 kHz and 60 dB
//! down from 4.6 kHz. It delays the sound by 23 samples at 16 kHz, 1.44 ms.

use crate::line::{saturated, Line};

/// The taps an odd distance from the centre, scaled by 2^14: of a half-band
/// filter the others are 0 but the centre, half the sum of these.
const TAPS: [i16; 24] = [
    -27, 49, -92, 155, -246, 375, -556, 816, -1_208, 1_876, -3_347, 10_387, 10_387, -3_347, 1_876,
    -1_208, 816, -556, 375, -246, 155, -92, 49, -27,
];

const TAP_BITS: u32 = 14;
const CENTRE: i32 = 1 << TAP_BITS;

/// 16 kHz to 8 kHz.
#[derive(Debug, Clone)]
pub struct Halver {
    filtered: Line<24>,
    delayed: Line<12>,
}

impl Halver {
    pub const fn new() -> Self {
        Self { filtered: Line::silent(), delayed: Line::silent() }
    }

    /// Halves the rate of `wide` into the head of `narrow` and returns the
    /// samples written: one a pair, while both have room. An odd sample at
    /// the end of `wide` is not taken.
    pub fn halve(&mut self, wide: &[i16], narrow: &mut [i16]) -> usize {
        let (pairs, _) = wide.as_chunks();
        let pairs = pairs.iter().zip(narrow);
        let written = pairs.len();
        for ([first, second], out) in pairs {
            self.filtered.push(*first);
            let centre = i32::from(self.delayed.oldest()).wrapping_mul(CENTRE);
            self.delayed.push(*second);
            *out = scaled(self.filtered.weighed(&TAPS).wrapping_add(centre), TAP_BITS + 1);
        }
        written
    }
}

impl Default for Halver {
    fn default() -> Self {
        Self::new()
    }
}

/// 8 kHz to 16 kHz.
#[derive(Debug, Clone)]
pub struct Doubler {
    filtered: Line<24>,
    delayed: Line<12>,
}

impl Doubler {
    pub const fn new() -> Self {
        Self { filtered: Line::silent(), delayed: Line::silent() }
    }

    /// Doubles the rate of `narrow` into the head of `wide` and returns the
    /// samples written: a pair for each one, while both have room.
    pub fn double(&mut self, narrow: &[i16], wide: &mut [i16]) -> usize {
        let (pairs, _) = wide.as_chunks_mut();
        let pairs = narrow.iter().zip(pairs);
        let written = pairs.len().saturating_mul(2);
        for (sample, [first, second]) in pairs {
            self.filtered.push(*sample);
            self.delayed.push(*sample);
            *first = scaled(self.filtered.weighed(&TAPS), TAP_BITS);
            *second = self.delayed.oldest();
        }
        written
    }
}

impl Default for Doubler {
    fn default() -> Self {
        Self::new()
    }
}

/// `sum` by 2^-`bits`, rounded, held to the range of a sample.
fn scaled(sum: i32, bits: u32) -> i16 {
    let half = 1i32.wrapping_shl(bits.saturating_sub(1));
    saturated(sum.saturating_add(half) >> bits)
}
