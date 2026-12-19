//! What the RTCP walk and the packet views refuse.

/// Why the walk of a compound packet ended, or why a packet's body is not
/// the type its header states (RFC 3550 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RtcpError {
    #[error("{available} bytes left, short of the 4 of a packet header (RFC 3550 §6.4.1)")]
    ShortHeader { available: usize },
    #[error("version {0}, not 2 (RFC 3550 §6.4.1)")]
    Version(u8),
    #[error(
        "a length of {words} words after the header, {available} bytes left (RFC 3550 §6.4.1)"
    )]
    PastEnd { words: u16, available: usize },
    #[error("the padding bit set on an empty body, no byte left for the padding count (RFC 3550 §6.4.1)")]
    PaddingCountMissing,
    #[error("a padding count of 0, which counts its own octet at least (RFC 3550 §6.4.1)")]
    PaddingZero,
    #[error("a padding count of {0}, not a multiple of 4 (RFC 3550 §6.4.1)")]
    PaddingNotWords(u8),
    #[error("a padding count of {count}, {available} bytes after the header (RFC 3550 §6.4.1)")]
    PaddingPastEnd { count: u8, available: usize },
    #[error("a report of type {packet_type} with a body of {available} bytes, short of its sender (RFC 3550 §6.4)")]
    ShortReport { packet_type: u8, available: usize },
    #[error("{count} report blocks stated, {available} bytes left for them (RFC 3550 §6.4)")]
    ReportsPastEnd { count: u8, available: usize },
    #[error("an SDES chunk with {available} bytes left, short of its SSRC (RFC 3550 §6.5)")]
    SdesChunkPastEnd { available: usize },
    #[error("an SDES item of {length} bytes, {available} bytes left (RFC 3550 §6.5)")]
    SdesItemPastEnd { length: u8, available: usize },
    #[error(
        "an SDES chunk with no null item ending its list, or short of its padding (RFC 3550 §6.5)"
    )]
    SdesUnterminated,
    #[error("an SDES chunk padded with a non-null octet (RFC 3550 §6.5)")]
    SdesPaddingNotNull,
    #[error("a body of type {packet_type} with {available} bytes after its last entry, not all null (RFC 3550 §6.5, §6.6)")]
    TrailingBytes { packet_type: u8, available: usize },
    #[error("{count} sources stated, {available} bytes left for them (RFC 3550 §6.6)")]
    ByeSourcesPastEnd { count: u8, available: usize },
    #[error("a reason of {length} bytes, {available} bytes left (RFC 3550 §6.6)")]
    ByeReasonPastEnd { length: u8, available: usize },
}
