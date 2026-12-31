//! Why a packet is refused.

use rtp_wire::RtpError;

/// Why a context took no packet. No refusal changes a state, and none leaves
/// a plaintext in the buffer it was given.
///
/// Every refusal of an [`Unprotector`](crate::Unprotector) but
/// [`AuthenticationFailed`](Self::AuthenticationFailed) comes before the tag
/// is checked: it says what the packet claims, not who sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Fewer bytes than the header, the tag and the index take.
    #[error("{len} bytes, too short for a packet of the suite")]
    TooShort { len: usize },
    /// More bytes, protected, than [`MAX_PACKET_LEN`](crate::MAX_PACKET_LEN).
    #[error("{len} bytes protected, over the longest packet")]
    TooLong { len: usize },
    /// The caller's buffer does not hold the protected packet.
    #[error("the protected packet takes {needed} bytes, over the buffer's")]
    BufferTooSmall { needed: usize },
    /// The RTP header is not one, or its lengths pass the packet's end.
    #[error("no RTP header: {0}")]
    Header(#[from] RtpError),
    /// The first packet is not RTCP of version 2 (RFC 3550 §6, RFC 5761 §4).
    #[error("not an RTCP packet")]
    NotRtcp,
    /// The E flag is clear: an SRTCP packet sent unencrypted, which an SDES
    /// session without `UNENCRYPTED_SRTCP` never carries (RFC 4568 §6.3.2).
    #[error("an SRTCP packet sent unencrypted")]
    Unencrypted,
    /// The packet's master key identifier is not the one of the context's key,
    /// or it holds none (RFC 3711 §3.1): it is for another key.
    #[error("the packet's MKI is not the key's")]
    OtherMki,
    /// The authentication tag is not the packet's.
    #[error("the authentication tag does not verify")]
    AuthenticationFailed,
    /// The index was taken before: a replay when unprotecting, a second use
    /// of one keystream when protecting (RFC 3711 §3.3.2, §9.1).
    #[error("the packet index was already used")]
    Repeated,
    /// The index is behind the replay window, or before the first of its
    /// source, so whether it was taken is not known (RFC 3711 §3.3.2).
    #[error("the packet index is behind the replay window")]
    TooOld,
    /// The packet's source is new and every place is taken.
    #[error("a new source, and the context holds as many as it may")]
    TooManySources,
    /// The key served the packets its lifetime gives it, or the source its
    /// last index: the session needs a new master key (RFC 3711 §9.2).
    #[error("the master key is used up")]
    KeyExhausted,
}
