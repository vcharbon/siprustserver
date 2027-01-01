//! The keys a secured party draws: test keys, a function of what each is
//! drawn from, so a rerun of a cell states the same ones.

use std::num::NonZeroU16;

use sha1::{Digest, Sha1};
use srtp::{MasterKey, Protector, Suite};

/// The sources of a context made to compare its key: it protects nothing.
const NO_SOURCE: NonZeroU16 = NonZeroU16::MIN;

/// Whether two keys are one, whatever the lifetime and the MKI stated with
/// each.
pub(super) fn is_same(one: MasterKey, other: &MasterKey) -> bool {
    Protector::new(one, NO_SOURCE).holds(other)
}

/// The key of `suite` drawn from `from`: another `from` or suite gives
/// another key.
pub(super) fn drawn(suite: Suite, from: &str) -> MasterKey {
    let octets: Vec<u8> = (0..4_u8)
        .flat_map(|block| Sha1::digest(format!("{from}/{}/{block}", suite.name())))
        .collect();
    let (key, rest) = octets.split_at(suite.key_len());
    let (salt, _) = rest.split_at(suite.salt_len());
    MasterKey::new(suite, key, salt).expect("the lengths are the suite's own")
}
