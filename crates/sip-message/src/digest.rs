//! A stable 64-bit digest (FNV-1a) of bytes: the same bytes digest alike in
//! every process and build, so the spec a message body was sent from and the
//! wire that carried it name the body alike.

/// FNV-1a's 64-bit offset basis: the digest of no bytes.
pub(crate) const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// `hash` after `bytes`, FNV-1a.
pub(crate) fn hashed(hash: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(hash, |hash, &byte| (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME))
}

/// The digest of a message body, `None` for an empty one.
pub fn body_digest(body: &[u8]) -> Option<u64> {
    (!body.is_empty()).then(|| hashed(FNV_OFFSET, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_digests_by_its_bytes_alone() {
        assert_eq!(body_digest(b""), None);
        assert_eq!(body_digest(b"a"), Some(0xaf63_dc4c_8601_ec8c));
        assert_ne!(body_digest(b"ab"), body_digest(b"ba"));
    }
}
