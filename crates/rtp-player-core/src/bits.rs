//! Fixed-width parts of a 64-bit value, taken by bytes rather than by a cast
//! that truncates.

/// The low 32 bits of `value`: `value` modulo 2^32.
pub(crate) const fn low32(value: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = value.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// The high 32 bits of `value`.
pub(crate) const fn high32(value: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = value.to_be_bytes();
    u32::from_be_bytes([b0, b1, b2, b3])
}

/// The high 16 bits of `value`.
pub(crate) const fn high16(value: u64) -> u16 {
    let [b0, b1, ..] = value.to_be_bytes();
    u16::from_be_bytes([b0, b1])
}
