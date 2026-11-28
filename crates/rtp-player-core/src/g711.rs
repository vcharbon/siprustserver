//! G.711 companding of 16-bit linear PCM, μ-law and A-law (ITU-T G.711,
//! RFC 3551 §4.5.14), by bit arithmetic: every input maps to a code and
//! every code to a sample, with no table and no panic. A negative sample's
//! magnitude is its one's complement, as in the ITU-T G.191 reference
//! coders, so a decision level is met at the same magnitude on both sides
//! of zero.

const MULAW_BIAS: u32 = 0x84;
const MULAW_CLIP: u32 = 32635;
const MULAW_SIGN: u8 = 0x80;
const ALAW_TOGGLE_POSITIVE: u8 = 0xd5;
const ALAW_TOGGLE_NEGATIVE: u8 = 0x55;

/// The μ-law code of `sample`. Magnitudes past 32635 encode as 32635.
pub fn mulaw_encode(sample: i16) -> u8 {
    let (sign, magnitude) = if sample < 0 { (MULAW_SIGN, !sample) } else { (0, sample) };
    let biased = u32::from(magnitude.unsigned_abs()).min(MULAW_CLIP).saturating_add(MULAW_BIAS);
    let exponent = (biased >> 7).checked_ilog2().unwrap_or(0);
    let mantissa = (biased >> exponent.saturating_add(3)) & 0x0f;
    !(sign | low8((exponent << 4) | mantissa))
}

/// The sample of the μ-law code `code`, in `-32124..=32124`.
pub fn mulaw_decode(code: u8) -> i16 {
    let code = !code;
    let exponent = u32::from((code >> 4) & 0x07);
    let mantissa = u32::from(code & 0x0f);
    let magnitude =
        ((mantissa << 3).saturating_add(MULAW_BIAS) << exponent).saturating_sub(MULAW_BIAS);
    signed(code & MULAW_SIGN != 0, magnitude)
}

/// The A-law code of `sample`, its 13 high bits companded.
pub fn alaw_encode(sample: i16) -> u8 {
    let linear = i32::from(sample) >> 3;
    let (toggle, magnitude) = if linear >= 0 {
        (ALAW_TOGGLE_POSITIVE, linear.unsigned_abs())
    } else {
        (ALAW_TOGGLE_NEGATIVE, (!linear).unsigned_abs())
    };
    let segment = (magnitude >> 4).checked_ilog2().unwrap_or(0);
    let step = if segment < 2 { 1 } else { segment };
    let mantissa = (magnitude >> step) & 0x0f;
    low8((segment << 4) | mantissa) ^ toggle
}

/// The sample of the A-law code `code`, in `-32256..=32256`.
pub fn alaw_decode(code: u8) -> i16 {
    let code = code ^ ALAW_TOGGLE_NEGATIVE;
    let mantissa = u32::from(code & 0x0f) << 4;
    let segment = u32::from((code & 0x70) >> 4);
    let magnitude = match segment {
        0 => mantissa.saturating_add(8),
        _ => mantissa.saturating_add(0x108) << segment.saturating_sub(1),
    };
    signed(code & 0x80 == 0, magnitude)
}

/// `magnitude`, at most 32767, as a sample, negative when `negative`.
fn signed(negative: bool, magnitude: u32) -> i16 {
    let magnitude = i16::try_from(magnitude).unwrap_or(i16::MAX);
    if negative {
        magnitude.saturating_neg()
    } else {
        magnitude
    }
}

/// The low 8 bits of `value`.
const fn low8(value: u32) -> u8 {
    let [low, ..] = value.to_le_bytes();
    low
}
