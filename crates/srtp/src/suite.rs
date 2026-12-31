//! The crypto suites: their names and their lengths.

/// A crypto suite of RFC 4568 §6.2 and RFC 7714 §14.1. Which suites a
/// description offers, and in what order, is the caller's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    /// AES-128 in counter mode, HMAC-SHA1 cut to 80 bits (RFC 4568 §6.2.1).
    AesCm128HmacSha1_80,
    /// AES-128 in Galois/counter mode, a 128-bit tag (RFC 7714 §12).
    AeadAes128Gcm,
    /// AES-256 in Galois/counter mode, a 128-bit tag (RFC 7714 §12).
    AeadAes256Gcm,
}

/// The bytes of the E flag and the SRTCP index (RFC 3711 §3.4).
const SRTCP_WORD_LEN: usize = 4;

impl Suite {
    /// Every suite of the crate.
    pub const ALL: [Self; 3] =
        [Self::AesCm128HmacSha1_80, Self::AeadAes128Gcm, Self::AeadAes256Gcm];

    /// The name a `crypto` attribute gives the suite.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AesCm128HmacSha1_80 => "AES_CM_128_HMAC_SHA1_80",
            Self::AeadAes128Gcm => "AEAD_AES_128_GCM",
            Self::AeadAes256Gcm => "AEAD_AES_256_GCM",
        }
    }

    /// The suite named `name`, compared without case (RFC 4568 §4), or `None`
    /// for one this crate does not hold.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|suite| suite.name().eq_ignore_ascii_case(name))
    }

    /// The bytes of the master key.
    pub const fn key_len(self) -> usize {
        match self {
            Self::AesCm128HmacSha1_80 | Self::AeadAes128Gcm => 16,
            Self::AeadAes256Gcm => 32,
        }
    }

    /// The bytes of the master salt.
    pub const fn salt_len(self) -> usize {
        match self {
            Self::AesCm128HmacSha1_80 => 14,
            Self::AeadAes128Gcm | Self::AeadAes256Gcm => 12,
        }
    }

    /// The bytes protection adds to an RTP packet: the authentication tag. A key
    /// that states an MKI adds its octets.
    pub const fn rtp_overhead(self) -> usize {
        match self {
            Self::AesCm128HmacSha1_80 => crate::cm::TAG_LEN,
            Self::AeadAes128Gcm | Self::AeadAes256Gcm => crate::gcm::TAG_LEN,
        }
    }

    /// The bytes protection adds to an RTCP packet: the tag, the E flag and
    /// the SRTCP index. A key that states an MKI adds its octets.
    pub const fn rtcp_overhead(self) -> usize {
        self.rtp_overhead().saturating_add(SRTCP_WORD_LEN)
    }
}
