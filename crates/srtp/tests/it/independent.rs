//! Whole packets of two independent implementations, copied from their
//! public tests with their licences beside them: `tests/data/LICENSE-libsrtp`
//! (<https://github.com/cisco/libsrtp>, BSD 3-clause) and
//! `tests/data/LICENSE-pion` (<https://github.com/pion/srtp>, MIT).
//!
//! Each starts at the master key, so they hold the key derivation too, which
//! the vectors of RFC 7714 leave out: the place of an SRTCP label (RFC 3711
//! erratum 3712) and a 96-bit master salt (RFC 7714 erratum 4938).

use srtp::{MasterKey, Protector, Suite, Unprotector};

use crate::common::{hex, one_source, protected_rtcp, protected_rtp};

/// One key's packets: the SRTP packet is the first of its source, the SRTCP
/// packet carries index 1.
struct Published {
    suite: Suite,
    key: &'static str,
    salt: &'static str,
    rtp: &'static str,
    srtp: &'static str,
    rtcp: &'static str,
    srtcp: &'static str,
}

impl Published {
    fn key(&self) -> MasterKey {
        MasterKey::new(self.suite, &hex(self.key), &hex(self.salt)).expect("the suite's lengths")
    }
}

/// libsrtp v2.6.0, `test/srtp_driver.c`, `srtp_validate`.
const LIBSRTP_AES_CM: Published = Published {
    suite: Suite::AesCm128HmacSha1_80,
    key: "e1f97a0d3e018be0d64fa32c06de4139",
    salt: "0ec675ad498afeebb6960b3aabe6",
    rtp: "800f1234decafbadcafebabeabababababababababababababababab",
    srtp: "800f1234decafbadcafebabe4e55dc4ce79978d88ca4d215949d2402b78d6acc\
          99ea179b8dbb",
    rtcp: "81c8000bcafebabeabababababababababababababababab",
    srtcp: "81c8000bcafebabe7128035be487b9bdbef89041f977a5a880000001993e08cd\
          54d6c1230798",
};

/// libsrtp v2.6.0, `test/srtp_driver.c`, `srtp_validate_gcm`.
const LIBSRTP_AES_128_GCM: Published = Published {
    suite: Suite::AeadAes128Gcm,
    key: "000102030405060708090a0b0c0d0e0f",
    salt: "a0a1a2a3a4a5a6a7a8a9aaab",
    rtp: "800f1234decafbadcafebabeabababababababababababababababab",
    srtp: "800f1234decafbadcafebabec5002ede04cfdd2eb91159e0880aa06ed2976826\
          f796b201df3131a127e8a392",
    rtcp: "81c8000bcafebabeabababababababababababababababab",
    srtcp: "81c8000bcafebabec98b8b5df0392a55852b6c21ac8e7025c52c6fbea2b3b446\
          ea31123ba88ce61e80000001",
};

/// pion/srtp v3.0.4, `srtp_cipher_test.go`, `ProtectionProfileAeadAes256Gcm`;
/// the master salt is cut to the suite's 12 bytes, as that library does.
const PION_AES_256_GCM: Published = Published {
    suite: Suite::AeadAes256Gcm,
    key: "000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f",
    salt: "a0a1a2a3a4a5a6a7a8a9aaab",
    rtp: "800f1234decafbadcafebabeabababababababababababababababab",
    srtp: "800f1234decafbadcafebabeaf49968f7e9c43f801dd0c848b1ec9b029cdf85c\
          b79a2f9560d4697598507725",
    rtcp: "81c8000bcafebabeabababababababababababababababab",
    srtcp: "81c8000bcafebabe9822ba22961c3148e7b7ec4f09f426dcf6b59a75adec74fd\
          b951b6668424d4e280000001",
};

const PUBLISHED: [Published; 3] = [LIBSRTP_AES_CM, LIBSRTP_AES_128_GCM, PION_AES_256_GCM];

#[test]
fn their_packets_are_the_ones_protection_makes() {
    for published in PUBLISHED {
        let mut sender = Protector::new(published.key(), one_source());
        let srtp = protected_rtp(&mut sender, &hex(published.rtp)).expect("protected");
        assert_eq!(srtp, hex(published.srtp), "{:?}", published.suite);
        let first = protected_rtcp(&mut sender, &hex(published.rtcp)).expect("protected");
        let second = protected_rtcp(&mut sender, &hex(published.rtcp)).expect("protected");
        assert_ne!(first, second);
        assert_eq!(second, hex(published.srtcp), "{:?}", published.suite);
    }
}

#[test]
fn their_protected_packets_are_unprotected() {
    for published in PUBLISHED {
        let mut receiver = Unprotector::new(published.key(), one_source());
        let mut srtp = hex(published.srtp);
        assert_eq!(receiver.unprotect_rtp(&mut srtp), Ok(&hex(published.rtp)[..]));
        let mut srtcp = hex(published.srtcp);
        assert_eq!(receiver.unprotect_rtcp(&mut srtcp), Ok(&hex(published.rtcp)[..]));
    }
}
