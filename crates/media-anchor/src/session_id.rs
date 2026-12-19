//! The relay's id of a session the B2BUA names: the simulated relay keys a
//! session by a 64-bit id, so the name is hashed to one, by FNV-1a over its
//! bytes. The function is spelled out, not a `std` hasher, so that every
//! anchor on a relay, in any process and any build, draws the same id from
//! one name: any node holding a call's record may release its session. Two
//! names share an id by odds, about `sessions / 2^64` for a session, and
//! then share one relay session.

use media_relay_core::SessionId;

/// FNV-1a's 64-bit offset basis.
const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a's 64-bit prime.
const PRIME: u64 = 0x0000_0100_0000_01b3;

/// The relay's id of the session named `name`.
pub(crate) fn of(name: &str) -> SessionId {
    let mut hash = OFFSET_BASIS;
    for byte in name.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    SessionId(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_name_draws_one_id_and_two_names_two() {
        assert_eq!(of("w0|cid@host|ftag#k3x9a2bq"), of("w0|cid@host|ftag#k3x9a2bq"));
        assert_ne!(of("w0|cid@host|ftag#k3x9a2bq"), of("w0|cid@host|ftag#k3x9a2bz"));
    }

    /// FNV-1a's published values: the empty string hashes to the offset
    /// basis, and "a" to `0xaf63dc4c8601ec8c`.
    #[test]
    fn the_id_is_fnv_1a_of_the_name() {
        assert_eq!(of(""), SessionId(OFFSET_BASIS));
        assert_eq!(of("a"), SessionId(0xaf63_dc4c_8601_ec8c));
    }
}
