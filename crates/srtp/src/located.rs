//! A packet at its place: its source, its index and the bytes around its
//! body, and what the ciphers take from them.

use rtp_wire::Ssrc;

/// The bytes of an RTCP packet sent in the clear: the first header and the
/// sender's SSRC (RFC 3711 §3.4).
pub(crate) const RTCP_CLEAR_LEN: usize = 8;

/// The E flag, the high bit of the word that ends with the SRTCP index.
pub(crate) const ENCRYPTED: u32 = 1 << 31;

/// What is authenticated beside the body.
#[derive(Clone, Copy)]
pub(crate) enum Clear<'a> {
    /// The RTP header, its CSRCs and its extension.
    Rtp(&'a [u8]),
    /// The clear bytes of the RTCP packet, and its word of the E flag and
    /// the index as it is on the wire.
    Rtcp(&'a [u8; RTCP_CLEAR_LEN], [u8; 4]),
}

/// One packet: `index` is the 48 bits of SRTP or the 31 of SRTCP.
#[derive(Clone, Copy)]
pub(crate) struct Located<'a> {
    pub(crate) ssrc: Ssrc,
    pub(crate) index: u64,
    pub(crate) clear: Clear<'a>,
}

impl Located<'_> {
    /// The first counter block of AES-CM (RFC 3711 §4.1.1), `salt` the 112
    /// bits of the session salt.
    pub(crate) fn counter_block(&self, salt: u128) -> [u8; 16] {
        ((salt << 16) ^ (u128::from(self.ssrc.get()) << 64) ^ (u128::from(self.index) << 16))
            .to_be_bytes()
    }

    /// The nonce of AES-GCM (RFC 7714 §8.1, §9.1), `salt` the 96 bits of the
    /// session salt.
    pub(crate) fn nonce(&self, salt: u128) -> [u8; 12] {
        let block = salt ^ (u128::from(self.ssrc.get()) << 48) ^ u128::from(self.index);
        let [_, _, _, _, nonce @ ..] = block.to_be_bytes();
        nonce
    }

    /// The bytes authenticated before the body.
    pub(crate) const fn head(&self) -> &[u8] {
        match self.clear {
            Clear::Rtp(header) => header,
            Clear::Rtcp(header, _) => header,
        }
    }

    /// The bytes HMAC-SHA1 takes after the body (RFC 3711 §4.2): the rollover
    /// counter of an SRTP packet, the E flag and index of an SRTCP one.
    pub(crate) const fn tail(&self) -> [u8; 4] {
        match self.clear {
            Clear::Rtp(_) => {
                let [_, _, roc @ .., _, _] = self.index.to_be_bytes();
                roc
            }
            Clear::Rtcp(_, word) => word,
        }
    }
}
