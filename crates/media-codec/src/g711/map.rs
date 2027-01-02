//! One law's octets turned into the other's with no decoding.

use super::Law;

/// ITU-T G.711 Table 3: the A-law value number, from 1, of each μ-law value
/// number, from 0.
#[rustfmt::skip]
const TO_A: [u8; 128] = [
    1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
    9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
    25, 27, 29, 31, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44,
    46, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62,
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
    81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96,
    97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112,
    113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128,
];

/// ITU-T G.711 Table 4: the μ-law value number, from 0, of each A-law value
/// number, from 1.
#[rustfmt::skip]
const TO_MU: [u8; 128] = [
    1, 3, 5, 7, 9, 11, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23,
    24, 25, 26, 27, 28, 29, 30, 31, 32, 32, 33, 33, 34, 34, 35, 35,
    36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 48, 49, 49,
    50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 64,
    65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 79,
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
    96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111,
    112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127,
];

/// The bits of a code that are not its sign, which both laws give as 0x80
/// where the value is positive.
const NUMBER: u8 = 0x7f;

/// The even bits, which A-law inverts.
const EVEN: u8 = 0x55;

/// The octet of one law for each octet of another, by the conversion tables
/// of ITU-T G.711 §3.5. A code keeps its sign, either zero of the μ-law too.
#[derive(Debug, Clone)]
pub struct LawMap([u8; 256]);

impl LawMap {
    /// The map from the codes of `from` to those of `to`.
    pub fn new(from: Law, to: Law) -> Self {
        let mut codes = [0; 256];
        for (code, mapped) in (0..=u8::MAX).zip(codes.iter_mut()) {
            *mapped = match (from, to) {
                (Law::Mu, Law::A) => a_law(code),
                (Law::A, Law::Mu) => mu_law(code),
                (Law::A, Law::A) | (Law::Mu, Law::Mu) => code,
            };
        }
        Self(codes)
    }

    /// The code `code` maps to.
    pub fn of(&self, code: u8) -> u8 {
        self.0.get(usize::from(code)).copied().unwrap_or(code)
    }

    /// Replaces each octet of `payload` by the one it maps to.
    pub fn apply(&self, payload: &mut [u8]) {
        for octet in payload {
            *octet = self.of(*octet);
        }
    }
}

/// The A-law code of the μ-law `code`.
fn a_law(code: u8) -> u8 {
    let number = TO_A.get(usize::from(!code & NUMBER)).copied().unwrap_or(1);
    (code & !NUMBER) | (number.saturating_sub(1) ^ EVEN)
}

/// The μ-law code of the A-law `code`.
fn mu_law(code: u8) -> u8 {
    let number = TO_MU.get(usize::from((code ^ EVEN) & NUMBER)).copied().unwrap_or(0);
    (code & !NUMBER) | (!number & NUMBER)
}
