//! The key of a context stated again with another MKI or lifetime: those two
//! change, and nothing the key was used for is forgotten.

use srtp::{
    Lifetime, MasterKey, Mki, OtherKey, PacketsLeft, Protector, Refusal, Suite, Unprotector,
};

use crate::common::{
    ends, key, one_source, protected_rtcp, protected_rtp, rtcp, rtp, unprotected_rtcp,
    unprotected_rtp,
};

const A: u32 = 0x5555_0001;

/// Numbers of one source that end at rollover counter 2.
const OVER_TWO_ROLLOVERS: [u16; 5] = [30_000, 60_000, 20_000, 50_000, 10_000];

const WHOLE: PacketsLeft = PacketsLeft { srtp: 1 << 48, srtcp: 1 << 31 };

/// The key of [`ends`], stated with the MKI `n`.
fn stated(suite: Suite, n: u8) -> MasterKey {
    key(suite, 1).with_mki(Mki::new(&[n, n]).expect("an MKI"))
}

fn lasting(suite: Suite, packets: u64) -> MasterKey {
    key(suite, 1).with_lifetime(Lifetime::new(packets).expect("a lifetime"))
}

/// Both ends of [`A`] at rollover counter 2 with one report, 5 packets and 1.
fn used(suite: Suite) -> (Protector, Unprotector) {
    let (mut sender, mut receiver) = ends(suite, 1);
    for seq in OVER_TWO_ROLLOVERS {
        let packet = protected_rtp(&mut sender, &rtp(A, seq)).expect("protected");
        unprotected_rtp(&mut receiver, &packet).expect("taken");
    }
    let report = protected_rtcp(&mut sender, &rtcp(A)).expect("protected");
    unprotected_rtcp(&mut receiver, &report).expect("taken");
    (sender, receiver)
}

#[test]
fn the_mki_changes_and_the_counters_stay() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = used(suite);
        assert_eq!(sender.restated(stated(suite, 2)), Ok(()));
        assert_eq!(receiver.restated(stated(suite, 2)), Ok(()));
        assert_eq!(sender.rtp_overhead(), suite.rtp_overhead() + 2);

        assert_eq!(protected_rtp(&mut sender, &rtp(A, 10_000)), Err(Refusal::Repeated));
        let mut twin = Protector::new(stated(suite, 2), one_source());
        let made = OVER_TWO_ROLLOVERS.map(|seq| protected_rtp(&mut twin, &rtp(A, seq)));
        let last = made[4].clone().expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &last), Err(Refusal::Repeated));
        let report = protected_rtcp(&mut twin, &rtcp(A)).expect("index 0");
        assert_eq!(unprotected_rtcp(&mut receiver, &report), Err(Refusal::Repeated));

        let packet = protected_rtp(&mut sender, &rtp(A, 10_001)).expect("protected");
        assert_eq!(protected_rtp(&mut twin, &rtp(A, 10_001)), Ok(packet.clone()));
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 10_001)));
        let report = protected_rtcp(&mut sender, &rtcp(A)).expect("protected");
        assert_eq!(protected_rtcp(&mut twin, &rtcp(A)), Ok(report.clone()));
        assert_eq!(unprotected_rtcp(&mut receiver, &report), Ok(rtcp(A)));

        let mut other = Protector::new(stated(suite, 3), one_source());
        let packet = protected_rtp(&mut other, &rtp(A, 10_002)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Err(Refusal::OtherMki));
    }
}

/// The packets counted stay counted: a lifetime they pass leaves none, and one
/// they do not leaves the rest.
#[test]
fn the_lifetime_changes_and_the_packets_stay_counted() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = used(suite);
        let left = PacketsLeft { srtp: WHOLE.srtp - 5, srtcp: WHOLE.srtcp - 1 };
        assert_eq!((sender.packets_left(), receiver.packets_left()), (left, left));
        let ahead = protected_rtp(&mut sender, &rtp(A, 10_001)).expect("protected");

        for (packets, srtp, srtcp) in [(3, 0, 1), (6, 0, 4), (8, 1, 6)] {
            assert_eq!(sender.restated(lasting(suite, packets)), Ok(()));
            assert_eq!(sender.packets_left(), PacketsLeft { srtp, srtcp });
        }
        assert_eq!(sender.restated(lasting(suite, 7)), Ok(()));
        assert_eq!(protected_rtp(&mut sender, &rtp(A, 10_002)), Err(Refusal::KeyExhausted));
        assert_eq!(protected_rtcp(&mut sender, &rtcp(A)), Err(Refusal::KeyExhausted));

        assert_eq!(receiver.restated(lasting(suite, 3)), Ok(()));
        assert_eq!(receiver.packets_left(), PacketsLeft { srtp: 0, srtcp: 1 });
        assert_eq!(unprotected_rtp(&mut receiver, &ahead), Err(Refusal::KeyExhausted));
        assert_eq!(receiver.restated(key(suite, 1)), Ok(()));
        assert_eq!(receiver.packets_left(), left);
        assert_eq!(unprotected_rtp(&mut receiver, &ahead), Ok(rtp(A, 10_001)));
    }
}

/// A key the context does not run under, one it left included, is refused and
/// its MKI and lifetime with it.
#[test]
fn a_key_not_held_is_not_restated() {
    for suite in Suite::ALL {
        let (sender, receiver) = used(suite);
        let mut sender = sender.rekeyed(key(suite, 100)).expect("another key");
        let mut receiver = receiver.rekeyed(key(suite, 100)).expect("another key");
        for other in [stated(suite, 2), lasting(suite, 1), key(suite, 50)] {
            assert_eq!(sender.restated(other), Err(OtherKey));
        }
        for other in [stated(suite, 2), lasting(suite, 1), key(suite, 50)] {
            assert_eq!(receiver.restated(other), Err(OtherKey));
        }
        assert_eq!((sender.packets_left(), receiver.packets_left()), (WHOLE, WHOLE));
        let packet = protected_rtp(&mut sender, &rtp(A, 10_001)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 10_001)));
    }
}

#[test]
fn a_key_is_the_same_whatever_is_stated_beside_it_and_no_other() {
    let lifetime = Lifetime::new(1 << 20).unwrap();
    for suite in Suite::ALL {
        let beside = key(suite, 1).with_lifetime(lifetime).with_mki(Mki::new(&[7]).unwrap());
        assert!(key(suite, 1).is_same_key(&beside) && beside.is_same_key(&key(suite, 1)));
        assert!(!key(suite, 1).is_same_key(&key(suite, 2)));
        let octets = vec![1; suite.key_len()];
        let salted = |salt: u8| MasterKey::new(suite, &octets, &vec![salt; suite.salt_len()]);
        assert!(!salted(1).unwrap().is_same_key(&salted(2).unwrap()), "another salt");
    }
}
