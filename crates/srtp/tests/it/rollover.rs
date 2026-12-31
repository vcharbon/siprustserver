//! Packets past the first rollover, on bytes. No implementation publishes one,
//! so these are derived, not independent: computed by a separate script from
//! the formulas of RFC 3711 §4.1.1 and §4.2 and RFC 7714 §8.1, once it gave the
//! published packets of the same keys at rollover counter 0.

use srtp::{MasterKey, Protector, Suite, Unprotector};

use crate::common::{hex, one_source, protected_rtp, rtp, unprotected_rtp};

const SOURCE: u32 = 0xcafe_babe;

/// Number 0x1234 of [`SOURCE`], protected below at rollover counter 1.
const PLAIN: &str = "800f1234decafbadcafebabeabababababababababababababababab";

/// A suite, its master key and salt, and [`PLAIN`] protected.
const DERIVED: [(Suite, &str, &str, &str); 3] = [
    (
        Suite::AesCm128HmacSha1_80,
        "e1f97a0d3e018be0d64fa32c06de4139",
        "0ec675ad498afeebb6960b3aabe6",
        "800f1234decafbadcafebabe179265c8bf303e4c24e7279f739bb5a6f8b3916fd670057bf1dc",
    ),
    (
        Suite::AeadAes128Gcm,
        "000102030405060708090a0b0c0d0e0f",
        "a0a1a2a3a4a5a6a7a8a9aaab",
        "800f1234decafbadcafebabe9d7216554fa1c04be92a1f15431a58935f44ef60e95321564f2a7b00\
         6782c1c0",
    ),
    (
        Suite::AeadAes256Gcm,
        "000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f",
        "a0a1a2a3a4a5a6a7a8a9aaab",
        "800f1234decafbadcafebabef7ab95ef51251b3bec28174b3bfda4b9ffd4010f40512925d0b4e55f\
         dbb13864",
    ),
];

fn master(suite: Suite, key: &str, salt: &str) -> MasterKey {
    MasterKey::new(suite, &hex(key), &hex(salt)).expect("the suite's lengths")
}

#[test]
fn a_packet_past_a_rollover_is_protected_under_its_counter() {
    for (suite, key, salt, protected) in DERIVED {
        let mut sender = Protector::new(master(suite, key, salt), one_source());
        for seq in [30_000, 60_000] {
            protected_rtp(&mut sender, &rtp(SOURCE, seq)).expect("protected");
        }
        assert_eq!(protected_rtp(&mut sender, &hex(PLAIN)), Ok(hex(protected)), "{suite:?}");
    }
}

/// The packets before the rollover were lost, or came before the key did.
#[test]
fn a_source_first_heard_just_past_its_rollover_is_taken() {
    for (suite, key, salt, protected) in DERIVED {
        let mut receiver = Unprotector::new(master(suite, key, salt), one_source());
        assert_eq!(unprotected_rtp(&mut receiver, &hex(protected)), Ok(hex(PLAIN)), "{suite:?}");
    }
}
