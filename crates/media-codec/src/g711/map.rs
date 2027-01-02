//! One law's octets turned into the other's with no decoding.

use super::Law;

/// The octet of one law for each octet of another: the code its decoded
/// sample encodes to. That departs from the conversion tables of ITU-T G.711
/// §3.5, by one step at most, and the two zeros of the μ-law take one code.
#[derive(Debug, Clone)]
pub struct LawMap([u8; 256]);

impl LawMap {
    /// The map from the codes of `from` to those of `to`.
    pub fn new(from: Law, to: Law) -> Self {
        let mut codes = [0; 256];
        for (code, mapped) in (0..=u8::MAX).zip(codes.iter_mut()) {
            *mapped = to.encode(from.decode(code));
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
