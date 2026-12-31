//! A new key in a session at an unchanged address: what goes on from the key
//! before, what starts again, and how a key held already is told.

use srtp::{
    Lifetime, MasterKey, Mki, PacketsLeft, Protector, Refusal, RekeyError, Suite, Unprotector,
};

use crate::common::{
    ends, key, one_source, protected_rtcp, protected_rtp, rtcp, rtp, sources, unprotected_rtcp,
    unprotected_rtp,
};

const A: u32 = 0x5555_0001;
const B: u32 = 0x5555_0002;

/// Numbers of one source that end at rollover counter 2.
const OVER_TWO_ROLLOVERS: [u16; 5] = [30_000, 60_000, 20_000, 50_000, 10_000];

fn old(suite: Suite) -> MasterKey {
    key(suite, 1)
}

fn new(suite: Suite) -> MasterKey {
    key(suite, 100)
}

/// `packet`, one bit of its tag turned.
fn forged(packet: &[u8]) -> Vec<u8> {
    let mut packet = packet.to_vec();
    *packet.last_mut().expect("not empty") ^= 1;
    packet
}

/// Both ends of [`A`] under the old key, at rollover counter 2.
fn ends_at_counter_2(suite: Suite) -> (Protector, Unprotector) {
    let (mut sender, mut receiver) = ends(suite, 2);
    for seq in OVER_TWO_ROLLOVERS {
        let packet = protected_rtp(&mut sender, &rtp(A, seq)).expect("protected");
        unprotected_rtp(&mut receiver, &packet).expect("taken");
    }
    (sender, receiver)
}

/// A sender that counted `numbers` of [`A`] under the new key alone.
fn counted_under_the_new_key(suite: Suite, numbers: &[u16]) -> Protector {
    let mut sender = Protector::new(new(suite), sources(2));
    for seq in numbers {
        protected_rtp(&mut sender, &rtp(A, *seq)).expect("protected");
    }
    sender
}

/// RFC 3711 §3.3.1 and §3.4: neither the rollover counter nor the SRTCP index
/// starts again.
#[test]
fn the_counters_go_on_under_a_new_key() {
    for suite in Suite::ALL {
        let (mut before, receiver) = ends_at_counter_2(suite);
        protected_rtcp(&mut before, &rtcp(A)).expect("index 0");
        let mut sender = before.rekeyed(new(suite)).expect("another key");
        let mut receiver = receiver.rekeyed(new(suite)).expect("another key");

        let mut counted = counted_under_the_new_key(suite, &OVER_TWO_ROLLOVERS);
        protected_rtcp(&mut counted, &rtcp(A)).expect("index 0");
        let packet = protected_rtp(&mut sender, &rtp(A, 10_001)).expect("protected");
        assert_eq!(protected_rtp(&mut counted, &rtp(A, 10_001)), Ok(packet.clone()));
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 10_001)));
        let packet = protected_rtcp(&mut sender, &rtcp(A)).expect("protected");
        assert_eq!(protected_rtcp(&mut counted, &rtcp(A)), Ok(packet.clone()));
        assert_eq!(unprotected_rtcp(&mut receiver, &packet), Ok(rtcp(A)));
    }
}

/// A source not heard under one key keeps its counter for the key after it.
#[test]
fn the_counter_goes_on_over_a_key_no_packet_came_under() {
    for suite in Suite::ALL {
        let (_, receiver) = ends_at_counter_2(suite);
        let between = receiver.rekeyed(key(suite, 50)).expect("another key");
        let mut receiver = between.rekeyed(new(suite)).expect("another key");
        let mut sender = counted_under_the_new_key(suite, &OVER_TWO_ROLLOVERS);
        let packet = protected_rtp(&mut sender, &rtp(A, 10_001)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 10_001)));
    }
}

/// A peer that starts its counter again is followed from its first authentic
/// packet; a forged one before it settles nothing.
#[test]
fn a_peer_that_starts_its_counter_again_is_followed() {
    for suite in Suite::ALL {
        let (_, receiver) = ends_at_counter_2(suite);
        let mut receiver = receiver.rekeyed(new(suite)).expect("another key");
        let mut sender = counted_under_the_new_key(suite, &[]);
        let packets = [10_001, 40_000, 65_535, 0]
            .map(|seq| protected_rtp(&mut sender, &rtp(A, seq)).expect("protected"));
        let refused = unprotected_rtp(&mut receiver, &forged(&packets[0]));
        assert_eq!(refused, Err(Refusal::AuthenticationFailed));
        for packet in packets {
            assert!(unprotected_rtp(&mut receiver, &packet).is_ok());
        }
    }
}

/// A source not heard under the new key goes on from its counter while a place
/// is left for those that come.
#[test]
fn a_silent_source_keeps_its_place_while_one_is_left() {
    for suite in Suite::ALL {
        let (_, receiver) = ends_at_counter_2(suite);
        let mut receiver = receiver.rekeyed(new(suite)).expect("another key");
        let mut sender = counted_under_the_new_key(suite, &OVER_TWO_ROLLOVERS);
        let packet = protected_rtp(&mut sender, &rtp(B, 1)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(B, 1)));
        assert_eq!(receiver.sources_held(), 2);
        let packet = protected_rtp(&mut sender, &rtp(A, 10_001)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 10_001)));
    }
}

/// Two trials at most: a source carried at counter 2 is not looked for at 1.
#[test]
fn no_counter_but_the_carried_one_and_0_is_tried() {
    for suite in Suite::ALL {
        let (_, receiver) = ends_at_counter_2(suite);
        let mut receiver = receiver.rekeyed(new(suite)).expect("another key");
        let mut sender = counted_under_the_new_key(suite, &[30_000, 60_000]);
        let at_1 = protected_rtp(&mut sender, &rtp(A, 10_001)).expect("protected");
        let refused = unprotected_rtp(&mut receiver, &at_1);
        assert_eq!(refused, Err(Refusal::AuthenticationFailed));
    }
}

/// The numbers used under the key before stay used for the sender; what the
/// receiver took of them says nothing of the new key's packets.
#[test]
fn a_number_used_before_the_new_key() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let packet = protected_rtp(&mut sender, &rtp(A, 10)).expect("protected");
        unprotected_rtp(&mut receiver, &packet).expect("taken");
        let packet = protected_rtcp(&mut sender, &rtcp(A)).expect("protected");
        unprotected_rtcp(&mut receiver, &packet).expect("taken");

        let mut sender = sender.rekeyed(new(suite)).expect("another key");
        assert_eq!(protected_rtp(&mut sender, &rtp(A, 10)), Err(Refusal::Repeated));
        assert!(protected_rtp(&mut sender, &rtp(A, 9)).is_ok(), "late, and never used");

        let mut receiver = receiver.rekeyed(new(suite)).expect("another key");
        let mut peer = counted_under_the_new_key(suite, &[]);
        let packet = protected_rtp(&mut peer, &rtp(A, 10)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 10)));
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Err(Refusal::Repeated));
        let packet = protected_rtcp(&mut peer, &rtcp(A)).expect("protected");
        assert_eq!(unprotected_rtcp(&mut receiver, &packet), Ok(rtcp(A)));
        assert_eq!(unprotected_rtcp(&mut receiver, &packet), Err(Refusal::Repeated));
    }
}

#[test]
fn the_new_key_has_its_own_lifetime_and_the_sources_their_places() {
    let short = Lifetime::new(2).expect("not 0");
    for suite in Suite::ALL {
        let mut sender = Protector::new(old(suite).with_lifetime(short), one_source());
        let mut receiver = Unprotector::new(old(suite).with_lifetime(short), one_source());
        assert_eq!(sender.packets_left(), PacketsLeft { srtp: 1, srtcp: 1 });
        let packet = protected_rtp(&mut sender, &rtp(A, 1)).expect("the last");
        unprotected_rtp(&mut receiver, &packet).expect("the last");
        assert_eq!(protected_rtp(&mut sender, &rtp(A, 2)), Err(Refusal::KeyExhausted));

        let mut sender = sender.rekeyed(new(suite)).expect("another key");
        let mut receiver = receiver.rekeyed(new(suite)).expect("another key");
        let whole = PacketsLeft { srtp: 1 << 48, srtcp: 1 << 31 };
        assert_eq!((sender.packets_left(), receiver.packets_left()), (whole, whole));
        assert_eq!((sender.sources_held(), receiver.sources_held()), (1, 1));
        assert_eq!(protected_rtp(&mut sender, &rtp(B, 1)), Err(Refusal::TooManySources));
        let packet = protected_rtp(&mut sender, &rtp(A, 2)).expect("the new key's first");
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 2)));
    }
}

/// The key a context runs under opens no other in its place: the indices used
/// under it would be free again.
#[test]
fn the_key_held_is_no_new_key() {
    let lifetime = Lifetime::new(1000).expect("not 0");
    let mki = Mki::new(&[1]).expect("an MKI");
    for suite in Suite::ALL {
        let (sender, receiver) = ends(suite, 1);
        let again = || old(suite).with_lifetime(lifetime).with_mki(mki.clone());
        assert_eq!(sender.rekeyed(again()).map(|_| ()), Err(RekeyError::SameKey));
        assert_eq!(receiver.rekeyed(again()).map(|_| ()), Err(RekeyError::SameKey));
        assert!(sender.holds(&again()) && receiver.holds(&again()));
    }
}

/// One bit of the key or of the salt makes another key, and so does the suite.
#[test]
fn another_key_is_told_from_the_one_held() {
    for suite in Suite::ALL {
        let bytes = vec![7; suite.key_len() + suite.salt_len()];
        let made = |bytes: &[u8]| {
            let (key, salt) = bytes.split_at(suite.key_len());
            MasterKey::new(suite, key, salt).expect("the suite's lengths")
        };
        let sender = Protector::new(made(&bytes), one_source());
        let receiver = Unprotector::new(made(&bytes), one_source());
        assert!(sender.holds(&made(&bytes)) && receiver.holds(&made(&bytes)));
        for at in 0..bytes.len() {
            let mut other = bytes.clone();
            other[at] ^= 1;
            assert!(!sender.holds(&made(&other)) && !receiver.holds(&made(&other)), "{at}");
        }
    }
    let all_zero = |suite: Suite| {
        MasterKey::new(suite, &vec![0; suite.key_len()], &vec![0; suite.salt_len()])
            .expect("the suite's lengths")
    };
    let sender = Protector::new(all_zero(Suite::AeadAes128Gcm), one_source());
    assert!(sender.holds(&all_zero(Suite::AeadAes128Gcm)));
    assert!(!sender.holds(&all_zero(Suite::AesCm128HmacSha1_80)));
}
