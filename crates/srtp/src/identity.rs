//! Which master key a context runs under, told without keeping the key.

use core::fmt;

use hmac::digest::CtOutput;
use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::cm::hmac_under;
use crate::key::MasterKey;

/// Which key a master key is, in 20 bytes the key is not read from: the
/// HMAC-SHA1 of its suite's name under the key and its salt. Two are equal for
/// one suite, key and salt alone, whatever lifetime and MKI are stated beside
/// them, and are compared in constant time. Its `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyIdentity(CtOutput<Hmac<Sha1>>);

impl KeyIdentity {
    pub fn of(key: &MasterKey) -> Self {
        let (master, salt) = key.keying().parts();
        let mut mac = hmac_under(master.iter().chain(salt));
        mac.update(key.suite().name().as_bytes());
        Self(mac.finalize())
    }
}

impl fmt::Debug for KeyIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyIdentity").finish_non_exhaustive()
    }
}
