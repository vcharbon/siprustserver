//! The constants of ITU-T G.722 §6.2, Tables 14, 15 and 17 to 21, and the
//! conversions between codewords and quantizer intervals.

/// The decision levels Q6 of the low band's quantizer (Table 14).
pub(super) const LOW_DECISIONS: [i16; 29] = [
    35, 72, 110, 150, 190, 233, 276, 323, 370, 422, 473, 530, 587, 650, 714, 786, 858, 940, 1_023,
    1_121, 1_219, 1_339, 1_458, 1_612, 1_765, 1_980, 2_195, 2_557, 2_919,
];

/// The output values QQ6 of the low band at 6 bits, interval 1 first.
const LOW_OUTPUTS: [i16; 30] = [
    17, 54, 91, 130, 170, 211, 254, 300, 347, 396, 447, 501, 558, 618, 682, 750, 822, 899, 982,
    1_072, 1_170, 1_279, 1_399, 1_535, 1_689, 1_873, 2_088, 2_376, 2_738, 3_101,
];

/// The output values QQ4 of the low band at 4 bits, interval 0 first.
const LOW_CORE_OUTPUTS: [i16; 8] = [0, 150, 323, 530, 786, 1_121, 1_612, 2_557];

/// The multipliers WL of the low band's scale, by the 4-bit interval.
const LOW_SCALING: [i16; 8] = [-60, -30, 58, 172, 334, 538, 1_198, 3_042];

/// The decision level Q2 of the high band's quantizer.
pub(super) const HIGH_DECISION: i16 = 564;

/// The output values QQ2 of the high band, interval 1 first.
const HIGH_OUTPUTS: [i16; 2] = [202, 926];

/// The multipliers WH of the high band's scale, interval 1 first.
const HIGH_SCALING: [i16; 2] = [-214, 798];

/// The fractional powers of two ILB (Table 15).
const ANTILOG: [i16; 32] = [
    2_048, 2_093, 2_139, 2_186, 2_233, 2_282, 2_332, 2_383, 2_435, 2_489, 2_543, 2_599, 2_656,
    2_714, 2_774, 2_834, 2_896, 2_960, 3_025, 3_091, 3_158, 3_228, 3_298, 3_371, 3_444, 3_520,
    3_597, 3_676, 3_756, 3_838, 3_922, 4_008,
];

/// What a codeword stands for in the quantizer that made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Level {
    /// The quantized difference for a scale of one, with its sign.
    pub(super) output: i16,
    /// What the codeword adds to the logarithmic scale.
    pub(super) scaling: i16,
}

/// The entry of `table` for `interval`, counted from `first`.
fn entry(table: &[i16], interval: u8, first: u8) -> i16 {
    let place = usize::from(interval.saturating_sub(first));
    table.get(place).copied().unwrap_or(0)
}

fn with_sign(negative: bool, magnitude: i16) -> i16 {
    if negative {
        magnitude.saturating_neg()
    } else {
        magnitude
    }
}

/// The 6-bit codeword of the low band for `interval`, 1 to 30 (Table 16).
pub(super) fn low_codeword(negative: bool, interval: u8) -> u8 {
    match (negative, interval) {
        (true, 1 | 2) => 64u8.saturating_sub(interval),
        (true, _) => 34u8.saturating_sub(interval),
        (false, _) => 62u8.saturating_sub(interval),
    }
}

/// The output value of a 6-bit codeword of the low band (Table 18). The
/// four codewords no encoder sends read as the smallest negative one.
pub(super) fn low_output(codeword: u8) -> i16 {
    let (negative, interval) = match codeword & 0x3f {
        0..=3 => (true, 1),
        code @ 4..=31 => (true, 34u8.saturating_sub(code)),
        code @ 32..=61 => (false, 62u8.saturating_sub(code)),
        code => (true, 64u8.saturating_sub(code)),
    };
    with_sign(negative, entry(&LOW_OUTPUTS, interval, 1))
}

/// What the 4 high bits of a low band codeword stand for, which alone drive
/// the predictor and the scale at both ends (Table 17).
pub(super) fn low_core(codeword: u8) -> Level {
    let (negative, interval) = match (codeword & 0x3f) >> 2 {
        0 => (false, 0),
        code @ 1..=7 => (true, 8u8.saturating_sub(code)),
        code => (false, 15u8.saturating_sub(code)),
    };
    Level {
        output: with_sign(negative, entry(&LOW_CORE_OUTPUTS, interval, 0)),
        scaling: entry(&LOW_SCALING, interval, 0),
    }
}

/// The 2-bit codeword of the high band for `interval`, 1 or 2 (Table 20).
pub(super) fn high_codeword(negative: bool, interval: u8) -> u8 {
    let largest = if negative { 2u8 } else { 4 };
    largest.saturating_sub(interval)
}

/// What a 2-bit codeword of the high band stands for (Table 21).
pub(super) fn high_level(codeword: u8) -> Level {
    let (negative, interval) = match codeword & 3 {
        0 => (true, 2),
        1 => (true, 1),
        2 => (false, 2),
        _ => (false, 1),
    };
    Level {
        output: with_sign(negative, entry(&HIGH_OUTPUTS, interval, 1)),
        scaling: entry(&HIGH_SCALING, interval, 1),
    }
}

/// The linear scale of the logarithmic one `log`, 11 bits of it a fraction
/// of an octave; at `highest` octaves it is 2^14 (method 2 of SCALEL and
/// SCALEH).
pub(super) fn linear_scale(log: i16, highest: i16) -> i16 {
    let (octave, fraction) = (log >> 11, (log >> 6) & 31);
    let mantissa = entry(&ANTILOG, u8::try_from(fraction).unwrap_or(0), 0);
    let down = highest.saturating_sub(octave).clamp(0, 15);
    (mantissa.saturating_mul(2) >> down).saturating_mul(4)
}
