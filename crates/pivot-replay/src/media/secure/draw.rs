//! The keys a secured party draws: test keys, a function of what each is
//! drawn from, so a rerun of a cell states the same ones.

use sha1::{Digest, Sha1};
use srtp::sdes::KeyParams;
use srtp::{MasterKey, Suite};

/// The key parameters of a key of `suite` drawn from `from`: another `from`
/// or suite gives another key.
pub(super) fn drawn(suite: Suite, from: &str) -> KeyParams {
    let octets: Vec<u8> = (0..4_u8)
        .flat_map(|block| Sha1::digest(format!("{from}/{}/{block}", suite.name())))
        .collect();
    let (key, rest) = octets.split_at(suite.key_len());
    let (salt, _) = rest.split_at(suite.salt_len());
    let key = MasterKey::new(suite, key, salt).expect("the lengths are the suite's own");
    srtp::sdes::write(&key)
}
