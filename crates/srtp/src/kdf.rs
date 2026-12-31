//! The session keys derived from a master key (RFC 3711 §4.3, RFC 6188 §3),
//! once per key: the derivation rate is 0.

use aes_gcm::aead::consts::U16;
use ctr::cipher::{BlockCipherEncrypt, BlockSizeUser};
use zeroize::Zeroizing;

use crate::cm::apply_keystream;

/// The labels of one kind of packet (RFC 3711 §4.3.1, §4.3.2). An SRTCP label
/// stands at the octet of an SRTP one (erratum 3712).
#[derive(Clone, Copy)]
pub(crate) struct Labels {
    pub(crate) encryption: u8,
    pub(crate) authentication: u8,
    pub(crate) salt: u8,
}

pub(crate) const SRTP: Labels = Labels { encryption: 0, authentication: 1, salt: 2 };
pub(crate) const SRTCP: Labels = Labels { encryption: 3, authentication: 4, salt: 5 };

/// A master key ready to derive from, with its salt.
pub(crate) struct Master<C> {
    pub(crate) cipher: C,
    pub(crate) salt: Zeroizing<u128>,
}

impl<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>> Master<C> {
    /// The first `N` bytes the PRF gives for `label` (RFC 3711 §4.3.3).
    pub(crate) fn derive<const N: usize>(&self, label: u8) -> Zeroizing<[u8; N]> {
        let mut out = Zeroizing::new([0; N]);
        let x = Zeroizing::new(*self.salt ^ (u128::from(label) << 48));
        let block = Zeroizing::new((*x << 16).to_be_bytes());
        let derived = apply_keystream(&self.cipher, &block, out.as_mut_slice());
        debug_assert!(derived.is_ok(), "a key is a few blocks of keystream");
        out
    }

    /// The session salt for `label`, `N` bytes read as one number.
    pub(crate) fn derive_salt<const N: usize>(&self, label: u8) -> Zeroizing<u128> {
        Zeroizing::new(number(self.derive::<N>(label).iter()))
    }
}

/// The 112 bits of master salt the PRF takes: a 96-bit salt fills the high
/// ones (RFC 7714 §11, erratum 4938).
pub(crate) fn prf_salt(salt: &[u8]) -> Zeroizing<u128> {
    Zeroizing::new(number(salt.iter().chain(core::iter::repeat(&0)).take(14)))
}

/// Bytes read as one big-endian number, 16 of them at most.
fn number<'a>(bytes: impl Iterator<Item = &'a u8>) -> u128 {
    bytes.fold(0, |n, byte| (n << 8) | u128::from(*byte))
}
