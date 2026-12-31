//! The master key identifier in a packet: where each suite puts it, on the
//! packets of an independent implementation, and the refusal of any other.
//!
//! The packets are of pion/srtp v3.0.4, `srtp_cipher_test.go`
//! (<https://github.com/pion/srtp>, MIT, `tests/data/LICENSE-pion`); the master
//! salt is cut to the suite's length, as that library does.

use srtp::{MasterKey, Mki, Protector, Refusal, Suite, Unprotector};

use crate::common::{
    ends, hex, key, one_source, protected_rtcp, protected_rtp, rtcp, rtp, unprotected_rtcp,
    unprotected_rtp,
};

const SOURCE: u32 = 0x5555_0001;
const KEY: &str = "000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f";
const SALT: &str = "a0a1a2a3a4a5a6a7a8a9aaabacad";
const RTP: &str = "800f1234decafbadcafebabeabababababababababababababababab";
const RTCP: &str = "81c8000bcafebabeabababababababababababababababab";

/// [`RTP`] and [`RTCP`] protected with the MKI 01020004, the SRTCP index 1.
const PUBLISHED: [(Suite, &str, &str); 3] = [
    (
        Suite::AesCm128HmacSha1_80,
        "800f1234decafbadcafebabee2d8df8f7a75d688c3502eeec2a9806601020004cd7c0d09ca4432a56e3d",
        "81c8000bcafebabe5674bf01813dc062ac1df6f75f77c68880000001010200043db7a19837ff64e5cbd2",
    ),
    (
        Suite::AeadAes128Gcm,
        "800f1234decafbadcafebabec5002ede04cfdd2eb91159e0880aa06ed2976826f796b201df3131a1\
         27e8a39201020004",
        "81c8000bcafebabec98b8b5df0392a55852b6c21ac8e7025c52c6fbea2b3b446ea31123ba88ce61e\
         8000000101020004",
    ),
    (
        Suite::AeadAes256Gcm,
        "800f1234decafbadcafebabeaf49968f7e9c43f801dd0c848b1ec9b029cdf85cb79a2f9560d46975\
         9850772501020004",
        "81c8000bcafebabe9822ba22961c3148e7b7ec4f09f426dcf6b59a75adec74fdb951b6668424d4e2\
         8000000101020004",
    ),
];

fn mki(octets: &[u8]) -> Mki {
    Mki::new(octets).expect("an MKI")
}

fn published(suite: Suite) -> MasterKey {
    let (key, salt) = (&hex(KEY)[..suite.key_len()], &hex(SALT)[..suite.salt_len()]);
    let key = MasterKey::new(suite, key, salt).expect("the suite's lengths");
    key.with_mki(mki(&[1, 2, 0, 4]))
}

#[test]
fn the_mki_is_where_each_suite_puts_it() {
    for (suite, srtp, srtcp) in PUBLISHED {
        let mut sender = Protector::new(published(suite), one_source());
        let mut receiver = Unprotector::new(published(suite), one_source());
        assert_eq!(protected_rtp(&mut sender, &hex(RTP)), Ok(hex(srtp)), "{suite:?}");
        protected_rtcp(&mut sender, &hex(RTCP)).expect("index 0");
        assert_eq!(protected_rtcp(&mut sender, &hex(RTCP)), Ok(hex(srtcp)), "{suite:?}");
        assert_eq!(unprotected_rtp(&mut receiver, &hex(srtp)), Ok(hex(RTP)), "{suite:?}");
        assert_eq!(unprotected_rtcp(&mut receiver, &hex(srtcp)), Ok(hex(RTCP)), "{suite:?}");
    }
}

/// Another MKI, or none, of a packet that is authentic in all the rest.
#[test]
fn a_packet_of_another_mki_is_refused() {
    for suite in Suite::ALL {
        let with = |octets: &[u8]| key(suite, 1).with_mki(mki(octets));
        let mut receiver = Unprotector::new(with(&[1, 2]), one_source());
        let mut sender = Protector::new(with(&[1, 2]), one_source());
        let (mut without, mut unaware) = ends(suite, 1);
        let mut other = Protector::new(with(&[1, 3]), one_source());

        for stranger in [&mut other, &mut without] {
            let packet = protected_rtp(stranger, &rtp(SOURCE, 1)).expect("protected");
            assert_eq!(unprotected_rtp(&mut receiver, &packet), Err(Refusal::OtherMki));
            let packet = protected_rtcp(stranger, &rtcp(SOURCE)).expect("protected");
            assert_eq!(unprotected_rtcp(&mut receiver, &packet), Err(Refusal::OtherMki));
        }
        let packet = protected_rtp(&mut sender, &rtp(SOURCE, 1)).expect("protected");
        assert_eq!(unprotected_rtp(&mut unaware, &packet), Err(Refusal::AuthenticationFailed));
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(SOURCE, 1)));
        let packet = protected_rtcp(&mut sender, &rtcp(SOURCE)).expect("protected");
        assert_eq!(unprotected_rtcp(&mut receiver, &packet), Ok(rtcp(SOURCE)));
    }
}

/// The MKI counts in every length: the room a sender asks for, the shortest
/// packet a receiver reads.
#[test]
fn the_longest_mki_counts_in_the_lengths() {
    for suite in Suite::ALL {
        let longest = || key(suite, 1).with_mki(mki(&[7; Mki::MAX_LEN]));
        let mut sender = Protector::new(longest(), one_source());
        let mut receiver = Unprotector::new(longest(), one_source());
        assert_eq!(sender.rtp_overhead(), suite.rtp_overhead() + 128);
        assert_eq!(sender.rtcp_overhead(), suite.rtcp_overhead() + 128);

        let packet = rtp(SOURCE, 1);
        let needed = packet.len() + sender.rtp_overhead();
        let mut tight = [&packet[..], &vec![0; sender.rtp_overhead() - 1]].concat();
        let refused = sender.protect_rtp(&mut tight, packet.len()).map(<[u8]>::len);
        assert_eq!(refused, Err(Refusal::BufferTooSmall { needed }));
        let made = protected_rtp(&mut sender, &packet).expect("protected");
        assert_eq!(made.len(), needed);
        let len = sender.rtp_overhead() - 1;
        assert_eq!(unprotected_rtp(&mut receiver, &made[..len]), Err(Refusal::TooShort { len }));
        assert_eq!(unprotected_rtp(&mut receiver, &made), Ok(packet));

        let made = protected_rtcp(&mut sender, &rtcp(SOURCE)).expect("protected");
        let len = 7 + sender.rtcp_overhead();
        assert_eq!(unprotected_rtcp(&mut receiver, &made[..len]), Err(Refusal::TooShort { len }));
        assert_eq!(unprotected_rtcp(&mut receiver, &made), Ok(rtcp(SOURCE)));
    }
}

#[test]
fn an_mki_is_1_to_128_octets_and_not_0() {
    for octets in [&[][..], &[0, 0], &[1; 129]] {
        assert_eq!(Mki::new(octets), None, "{octets:?}");
    }
    assert_eq!(mki(&[0, 1]).octets(), [0, 1]);
}
