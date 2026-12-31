//! AES in Galois/counter mode (RFC 7714 §8, §9).

use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::AesGcm;
use ctr::cipher::{BlockCipherEncrypt, BlockSizeUser};
use zeroize::Zeroizing;

use crate::key::fill;
use crate::located::{Clear, Located, RTCP_CLEAR_LEN};
use crate::refusal::Refusal;

/// The bytes of a tag, never truncated (RFC 7714 §13.2).
pub(crate) const TAG_LEN: usize = 16;

/// The session key of one kind of packet.
pub(crate) struct Gcm<C> {
    aead: AesGcm<C, U12>,
    salt: Zeroizing<u128>,
}

impl<C> Gcm<C>
where
    C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    /// The transform under the session `key` and the 96 bits of `salt`.
    pub(crate) fn new(key: &aes_gcm::Key<C>, salt: Zeroizing<u128>) -> Self {
        Self { aead: AesGcm::new(key), salt }
    }

    /// Encrypts `body` and writes the tag of the packet to `tag`.
    pub(crate) fn seal(
        &self,
        at: &Located<'_>,
        body: &mut [u8],
        tag: &mut [u8; TAG_LEN],
    ) -> Result<(), Refusal> {
        let nonce = at.nonce(*self.salt);
        let len = body.len();
        let made = with_associated(at, |associated| {
            self.aead.encrypt_inout_detached(&nonce.into(), associated, body.into())
        });
        fill(tag, &made.map_err(|_| Refusal::TooLong { len })?);
        Ok(())
    }

    /// Decrypts `body` once `tag` verifies; it is left as it was otherwise
    /// (RFC 7714 §5.3).
    pub(crate) fn open(
        &self,
        at: &Located<'_>,
        body: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Refusal> {
        let nonce = at.nonce(*self.salt);
        with_associated(at, |associated| {
            self.aead.decrypt_inout_detached(&nonce.into(), associated, body.into(), tag.into())
        })
        .map_err(|_| Refusal::AuthenticationFailed)
    }
}

/// `f` over the associated data of the packet: the header of an SRTP one
/// (RFC 7714 §8.2), the clear bytes then the word of an SRTCP one (§9.2).
fn with_associated<T>(at: &Located<'_>, f: impl FnOnce(&[u8]) -> T) -> T {
    match at.clear {
        Clear::Rtp(header) => f(header),
        Clear::Rtcp([a, b, c, d, e, g, h, i], [w, x, y, z]) => {
            let joined: [u8; RTCP_CLEAR_LEN + 4] = [*a, *b, *c, *d, *e, *g, *h, *i, w, x, y, z];
            f(&joined)
        }
    }
}
