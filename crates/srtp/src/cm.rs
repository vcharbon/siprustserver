//! AES-128 in counter mode with HMAC-SHA1 (RFC 3711 §4.1.1, §4.2.1).

use aes::Aes128Enc;
use aes_gcm::aead::consts::U16;
use ctr::cipher::{
    BlockCipherEncrypt, BlockSizeUser, InnerIvInit, StreamCipher, StreamCipherError,
};
use ctr::{Ctr128BE, CtrCore};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::kdf::{Labels, Master};
use crate::key::fill;
use crate::located::Located;
use crate::refusal::Refusal;

/// The bytes of a tag, 80 bits (RFC 4568 §6.2.1).
pub(crate) const TAG_LEN: usize = 10;

/// The bytes of the session authentication key (RFC 3711 §5.2).
const AUTH_KEY_LEN: usize = 20;

/// The block of SHA-1: HMAC pads a shorter key with zeros to it (RFC 2104 §2).
const HMAC_BLOCK_LEN: usize = 64;

/// HMAC-SHA1 under `key`, a key of [`HMAC_BLOCK_LEN`] bytes at most. No copy of
/// it is left behind.
pub(crate) fn hmac_under<'a>(key: impl Iterator<Item = &'a u8>) -> Hmac<Sha1> {
    let mut padded = Zeroizing::new([0; HMAC_BLOCK_LEN]);
    for (to, from) in padded.iter_mut().zip(key) {
        *to = *from;
    }
    Hmac::new((&*padded).into())
}

/// XORs `body` with the keystream that starts at the counter `block`, or
/// leaves it when the counter would wrap.
pub(crate) fn apply_keystream<C>(
    cipher: &C,
    block: &[u8; 16],
    body: &mut [u8],
) -> Result<(), StreamCipherError>
where
    C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>,
{
    Ctr128BE::from_core(CtrCore::inner_iv_init(cipher, block.into())).try_apply_keystream(body)
}

/// The session keys of one kind of packet.
pub(crate) struct Cm {
    cipher: Aes128Enc,
    salt: Zeroizing<u128>,
    mac: Hmac<Sha1>,
}

impl Cm {
    pub(crate) fn derive(master: &Master<Aes128Enc>, labels: Labels) -> Self {
        let key = master.derive::<16>(labels.encryption);
        let auth = master.derive::<AUTH_KEY_LEN>(labels.authentication);
        Self {
            cipher: Aes128Enc::new((&*key).into()),
            salt: master.derive_salt::<14>(labels.salt),
            mac: hmac_under(auth.iter()),
        }
    }

    /// Encrypts `body` and writes the tag of the packet to `tag`.
    pub(crate) fn seal(
        &self,
        at: &Located<'_>,
        body: &mut [u8],
        tag: &mut [u8; TAG_LEN],
    ) -> Result<(), Refusal> {
        self.crypt(at, body)?;
        let whole = self.authenticate(at, body).finalize().into_bytes();
        let [cut @ .., _, _, _, _, _, _, _, _, _, _] = <[u8; 20]>::from(whole);
        fill(tag, &cut);
        Ok(())
    }

    /// Decrypts `body` once `tag` verifies; it is left as it was otherwise.
    pub(crate) fn open(
        &self,
        at: &Located<'_>,
        body: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Refusal> {
        self.authenticate(at, body)
            .verify_truncated_left(tag)
            .map_err(|_| Refusal::AuthenticationFailed)?;
        self.crypt(at, body)
    }

    /// The HMAC of the packet with `body` encrypted.
    fn authenticate(&self, at: &Located<'_>, body: &[u8]) -> Hmac<Sha1> {
        let mut mac = self.mac.clone();
        mac.update(at.head());
        mac.update(body);
        mac.update(&at.tail());
        mac
    }

    fn crypt(&self, at: &Located<'_>, body: &mut [u8]) -> Result<(), Refusal> {
        apply_keystream(&self.cipher, &at.counter_block(*self.salt), body)
            .map_err(|_| Refusal::TooLong { len: body.len() })
    }
}
