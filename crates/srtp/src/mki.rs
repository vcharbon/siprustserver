//! The master key identifier (MKI) a key may state (RFC 3711 §3.1).

/// The octets every packet under one key carries beside its tag, in the clear
/// and not authenticated: they say which key the sender meant, and prove
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mki(Box<[u8]>);

/// The decimal digits of 2^1024 - 1, the largest number of
/// [`MAX_LEN`](Mki::MAX_LEN) octets.
const MAX_DIGITS: usize = 309;

impl Mki {
    /// The most octets an MKI takes (RFC 4568 §6.1).
    pub const MAX_LEN: usize = 128;

    /// The MKI of these `octets`, or `None` for none, for more than
    /// [`MAX_LEN`](Self::MAX_LEN), or for the number 0, which SDES cannot state
    /// (RFC 4568 §6.1).
    pub fn new(octets: &[u8]) -> Option<Self> {
        let in_bounds = octets.len() <= Self::MAX_LEN;
        let positive = octets.iter().any(|octet| *octet != 0);
        (in_bounds && positive).then(|| Self(octets.into()))
    }

    /// The octets as they are on the wire.
    pub fn octets(&self) -> &[u8] {
        &self.0
    }

    /// The decimal `number`, written without a leading zero, as `len` octets,
    /// or `None` when it does not fit them.
    pub(crate) fn from_decimal(number: &str, len: usize) -> Option<Self> {
        if len > Self::MAX_LEN || number.starts_with('0') {
            return None;
        }
        let mut octets = vec![0; len];
        for digit in number.chars() {
            let mut carry = u8::try_from(digit.to_digit(10)?).ok()?;
            for octet in octets.iter_mut().rev() {
                let shifted = u16::from(*octet).saturating_mul(10).saturating_add(carry.into());
                [carry, *octet] = shifted.to_be_bytes();
            }
            if carry != 0 {
                return None;
            }
        }
        Self::new(&octets)
    }

    /// The octets read as one number, in decimal.
    pub(crate) fn to_decimal(&self) -> String {
        let mut rest = self.0.clone();
        let mut digits = Vec::new();
        for _ in 0..MAX_DIGITS {
            if rest.iter().all(|octet| *octet == 0) {
                break;
            }
            let mut remainder = 0;
            for octet in &mut rest {
                let dividend = (remainder << 8) | u16::from(*octet);
                [_, *octet] = (dividend / 10).to_be_bytes();
                remainder = dividend % 10;
            }
            digits.extend(char::from_digit(remainder.into(), 10));
        }
        digits.iter().rev().collect()
    }
}
