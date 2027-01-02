//! What a sound or its codes hash to.

/// The FNV-1a hash of `octets`.
pub fn hash(octets: impl IntoIterator<Item = u8>) -> u64 {
    octets
        .into_iter()
        .fold(0xcbf2_9ce4_8422_2325, |h, o| (h ^ u64::from(o)).wrapping_mul(0x100_0000_01b3))
}

/// The hash of samples in little-endian octets.
pub fn hash_pcm(pcm: &[i16]) -> u64 {
    hash(pcm.iter().flat_map(|s| s.to_le_bytes()))
}
