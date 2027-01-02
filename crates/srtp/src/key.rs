//! The master key and salt a context is opened with, and their lifetime.

use core::fmt;

use zeroize::Zeroizing;

use crate::identity::KeyIdentity;
use crate::mki::Mki;
use crate::suite::Suite;

/// Key material of the wrong length for its suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a master key of {key} bytes and a salt of {salt}, not those of {}", .suite.name())]
pub struct KeyLengthError {
    pub suite: Suite,
    pub key: usize,
    pub salt: usize,
}

/// Why a context takes no new key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RekeyError {
    /// The key is the one the context runs under, or one a context before it
    /// ran under: its indices were used.
    #[error("the master key already served the session")]
    SameKey,
    /// The session ran under [`MAX_KEYS`] keys: it takes no other, since each
    /// is told from all those before it.
    #[error("the session ran under as many master keys as it may")]
    TooManyKeys,
}

/// The key given as restated is not the one the context runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the master key is not the one the context runs under")]
pub struct OtherKey;

/// The master keys one session runs under, from a context of `new` through
/// every `rekeyed` after it.
pub const MAX_KEYS: usize = 64;

/// The packets a master key serves (RFC 4568 §6.1): fewer than this many SRTP
/// packets and fewer than this many SRTCP packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lifetime(u64);

impl Lifetime {
    /// The longest lifetime of every suite, 2^48 (RFC 3711 §9.2).
    pub const MAX: Self = Self(1 << 48);

    /// A lifetime of `packets`, or `None` for 0 and past [`MAX`](Self::MAX).
    pub const fn new(packets: u64) -> Option<Self> {
        if packets == 0 || packets > Self::MAX.0 {
            None
        } else {
            Some(Self(packets))
        }
    }

    pub const fn packets(self) -> u64 {
        self.0
    }
}

/// The key and salt of each suite, wiped on drop.
pub(crate) enum Keying {
    AesCm128HmacSha1_80 { key: Zeroizing<[u8; 16]>, salt: Zeroizing<[u8; 14]> },
    AeadAes128Gcm { key: Zeroizing<[u8; 16]>, salt: Zeroizing<[u8; 12]> },
    AeadAes256Gcm { key: Zeroizing<[u8; 32]>, salt: Zeroizing<[u8; 12]> },
}

/// The master key and master salt of one direction of one session, wiped on
/// drop. It is not copied, two are compared by [`is_same_key`](Self::is_same_key)
/// alone, and its `Debug` names the suite,
/// the lifetime and the MKI alone.
pub struct MasterKey {
    keying: Box<Keying>,
    lifetime: Option<Lifetime>,
    mki: Option<Mki>,
}

impl MasterKey {
    /// The key `suite` runs under, refused when either length is not the
    /// suite's. The caller wipes its own copy.
    pub fn new(suite: Suite, key: &[u8], salt: &[u8]) -> Result<Self, KeyLengthError> {
        if key.len() != suite.key_len() || salt.len() != suite.salt_len() {
            return Err(KeyLengthError { suite, key: key.len(), salt: salt.len() });
        }
        let mut keying = Box::new(Keying::zeroed(suite));
        let (own_key, own_salt) = keying.parts_mut();
        fill(own_key, key);
        fill(own_salt, salt);
        Ok(Self { keying, lifetime: None, mki: None })
    }

    /// The same key, retired after `lifetime`. Without one it serves 2^48 SRTP
    /// and 2^31 SRTCP packets (RFC 3711 §9.2).
    #[must_use]
    pub fn with_lifetime(mut self, lifetime: Lifetime) -> Self {
        self.lifetime = Some(lifetime);
        self
    }

    /// The same key, stated by `mki` in every packet: the sender writes it, the
    /// receiver refuses a packet of another.
    #[must_use]
    pub fn with_mki(mut self, mki: Mki) -> Self {
        self.mki = Some(mki);
        self
    }

    /// Whether `other` has this suite, key and salt, whatever lifetime and MKI
    /// are stated beside either; told in constant time.
    pub fn is_same_key(&self, other: &Self) -> bool {
        KeyIdentity::of(self) == KeyIdentity::of(other)
    }

    pub fn suite(&self) -> Suite {
        match *self.keying {
            Keying::AesCm128HmacSha1_80 { .. } => Suite::AesCm128HmacSha1_80,
            Keying::AeadAes128Gcm { .. } => Suite::AeadAes128Gcm,
            Keying::AeadAes256Gcm { .. } => Suite::AeadAes256Gcm,
        }
    }

    /// The lifetime stated for the key, if one was.
    pub const fn lifetime(&self) -> Option<Lifetime> {
        self.lifetime
    }

    /// The MKI stated for the key, if one was.
    pub const fn mki(&self) -> Option<&Mki> {
        self.mki.as_ref()
    }

    pub(crate) const fn keying(&self) -> &Keying {
        &self.keying
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("suite", &self.suite())
            .field("lifetime", &self.lifetime)
            .field("mki", &self.mki)
            .finish_non_exhaustive()
    }
}

impl Keying {
    fn zeroed(suite: Suite) -> Self {
        match suite {
            Suite::AesCm128HmacSha1_80 => {
                Self::AesCm128HmacSha1_80 { key: [0; 16].into(), salt: [0; 14].into() }
            }
            Suite::AeadAes128Gcm => {
                Self::AeadAes128Gcm { key: [0; 16].into(), salt: [0; 12].into() }
            }
            Suite::AeadAes256Gcm => {
                Self::AeadAes256Gcm { key: [0; 32].into(), salt: [0; 12].into() }
            }
        }
    }

    /// The master key and the master salt.
    pub(crate) fn parts(&self) -> (&[u8], &[u8]) {
        match self {
            Self::AesCm128HmacSha1_80 { key, salt } => (key.as_slice(), salt.as_slice()),
            Self::AeadAes128Gcm { key, salt } => (key.as_slice(), salt.as_slice()),
            Self::AeadAes256Gcm { key, salt } => (key.as_slice(), salt.as_slice()),
        }
    }

    fn parts_mut(&mut self) -> (&mut [u8], &mut [u8]) {
        match self {
            Self::AesCm128HmacSha1_80 { key, salt } => (key.as_mut_slice(), salt.as_mut_slice()),
            Self::AeadAes128Gcm { key, salt } => (key.as_mut_slice(), salt.as_mut_slice()),
            Self::AeadAes256Gcm { key, salt } => (key.as_mut_slice(), salt.as_mut_slice()),
        }
    }
}

/// Copies `from` over `to`, as many bytes as the shorter holds: the callers
/// pass two slices of one length.
pub(crate) fn fill(to: &mut [u8], from: &[u8]) {
    debug_assert_eq!(to.len(), from.len());
    for (to, from) in to.iter_mut().zip(from) {
        *to = *from;
    }
}
