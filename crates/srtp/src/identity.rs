//! Which master key a context runs under, told without keeping the key.

use hmac::digest::CtOutput;
use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::cm::hmac_under;
use crate::key::MasterKey;

/// The HMAC-SHA1 of a suite's name under its master key and salt. Two are
/// equal for one suite, key and salt alone, and are compared in constant time.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Identity(CtOutput<Hmac<Sha1>>);

impl Identity {
    pub(crate) fn of(key: &MasterKey) -> Self {
        let (master, salt) = key.keying().parts();
        let mut mac = hmac_under(master.iter().chain(salt));
        mac.update(key.suite().name().as_bytes());
        Self(mac.finalize())
    }
}
