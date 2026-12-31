//! The session keys of a suite and the packet operations they give, one set
//! for SRTP and one for SRTCP.

use aes::{Aes128Enc, Aes256Enc};
use aes_gcm::aead::KeyInit;
use zeroize::Zeroizing;

use crate::cm::Cm;
use crate::gcm::Gcm;
use crate::kdf::{prf_salt, Labels, Master, SRTCP, SRTP};
use crate::key::{Keying, MasterKey};
use crate::located::Located;
use crate::refusal::Refusal;

/// The session keys of one kind of packet, on the heap: moving a context
/// leaves no copy of them behind.
pub(crate) enum Transform {
    Cm(Box<Cm>),
    Gcm128(Box<Gcm<Aes128Enc>>),
    Gcm256(Box<Gcm<Aes256Enc>>),
}

/// The transforms of a context.
pub(crate) struct Transforms {
    pub(crate) rtp: Transform,
    pub(crate) rtcp: Transform,
}

impl Transforms {
    /// The session keys `master` derives (RFC 3711 §4.3).
    pub(crate) fn derive(master: &MasterKey) -> Self {
        let of = |labels| Transform::derive(master.keying(), labels);
        Self { rtp: of(SRTP), rtcp: of(SRTCP) }
    }
}

impl Transform {
    fn derive(keying: &Keying, labels: Labels) -> Self {
        match keying {
            Keying::AesCm128HmacSha1_80 { key, salt } => {
                let cipher = Aes128Enc::new((&**key).into());
                let master = Master { cipher, salt: prf_salt(salt.as_slice()) };
                Self::Cm(Box::new(Cm::derive(&master, labels)))
            }
            Keying::AeadAes128Gcm { key, salt } => {
                let cipher = Aes128Enc::new((&**key).into());
                let master = Master { cipher, salt: prf_salt(salt.as_slice()) };
                let (key, salt) = gcm_session::<16, _>(&master, labels);
                Self::Gcm128(Box::new(Gcm::new((&*key).into(), salt)))
            }
            Keying::AeadAes256Gcm { key, salt } => {
                let cipher = Aes256Enc::new((&**key).into());
                let master = Master { cipher, salt: prf_salt(salt.as_slice()) };
                let (key, salt) = gcm_session::<32, _>(&master, labels);
                Self::Gcm256(Box::new(Gcm::new((&*key).into(), salt)))
            }
        }
    }

    /// Encrypts `body` and writes the packet's tag to `tag`, which holds the
    /// suite's tag length.
    pub(crate) fn seal(
        &self,
        at: &Located<'_>,
        body: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Refusal> {
        let len = tag.len();
        let short = |_| Refusal::TooShort { len };
        match self {
            Self::Cm(cm) => cm.seal(at, body, tag.try_into().map_err(short)?),
            Self::Gcm128(gcm) => gcm.seal(at, body, tag.try_into().map_err(short)?),
            Self::Gcm256(gcm) => gcm.seal(at, body, tag.try_into().map_err(short)?),
        }
    }

    /// Decrypts `body` once `tag` verifies; it is left as it was otherwise.
    pub(crate) fn open(
        &self,
        at: &Located<'_>,
        body: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Refusal> {
        let short = |_| Refusal::TooShort { len: tag.len() };
        match self {
            Self::Cm(cm) => cm.open(at, body, tag.try_into().map_err(short)?),
            Self::Gcm128(gcm) => gcm.open(at, body, tag.try_into().map_err(short)?),
            Self::Gcm256(gcm) => gcm.open(at, body, tag.try_into().map_err(short)?),
        }
    }

    /// `trailer`, what follows the body of an SRTCP packet, as its tag and
    /// its word: the word first under HMAC-SHA1 (RFC 3711 §3.4), the tag
    /// first under AES-GCM (RFC 7714 §9.2).
    pub(crate) fn split_trailer<'a>(
        &self,
        trailer: &'a mut [u8],
    ) -> Option<(&'a mut [u8], &'a mut [u8; 4])> {
        match self {
            Self::Cm(_) => trailer.split_first_chunk_mut().map(|(word, tag)| (tag, word)),
            Self::Gcm128(_) | Self::Gcm256(_) => trailer.split_last_chunk_mut(),
        }
    }
}

/// The session key and the 96-bit session salt of an AES-GCM suite.
fn gcm_session<const N: usize, C>(
    master: &Master<C>,
    labels: Labels,
) -> (Zeroizing<[u8; N]>, Zeroizing<u128>)
where
    C: ctr::cipher::BlockCipherEncrypt
        + ctr::cipher::BlockSizeUser<BlockSize = aes_gcm::aead::consts::U16>,
{
    (master.derive(labels.encryption), master.derive_salt::<12>(labels.salt))
}
