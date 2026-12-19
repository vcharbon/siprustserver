//! The payload hash a record keeps in place of the payload: 64-bit FNV-1a
//! (Fowler, Noll, Vo; the parameters of draft-eastlake-fnv), fixed so that
//! a packet recorded on one hop and the packet recorded on the next compare
//! equal by it, in any run and from any source of records.

/// The FNV-1a 64-bit offset basis.
const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// The FNV 64-bit prime, 2^40 + 2^8 + 0xb3.
const PRIME: u64 = 0x0000_0100_0000_01b3;

/// The 64-bit FNV-1a hash of some bytes: from the offset basis, each octet
/// in order XORed into the low octet, then the whole multiplied by the
/// prime modulo 2^64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PayloadHash(u64);

impl PayloadHash {
    /// The hash of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        let mut hash = OFFSET_BASIS;
        for byte in bytes {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(PRIME);
        }
        Self(hash)
    }

    /// The hash as a number.
    pub const fn get(self) -> u64 {
        self.0
    }
}
