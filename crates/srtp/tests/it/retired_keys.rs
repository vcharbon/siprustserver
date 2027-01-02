//! What the keys a session ran under before leave to the one it runs under:
//! their sources' places and counters, and the refusal of each as a new key.

use srtp::{
    KeyIdentity, MasterKey, Mki, Protector, Refusal, RekeyError, Suite, Unprotector, MAX_KEYS,
};

use crate::common::{
    ends, key, one_source, protected_rtcp, protected_rtp, rtcp, rtp, sources, unprotected_rtcp,
    unprotected_rtp,
};

const A: u32 = 0x5555_0001;
const B: u32 = 0x5555_0002;
const C: u32 = 0x5555_0003;
const D: u32 = 0x5555_0004;
const E: u32 = 0x5555_0005;

/// Numbers of one source that end at rollover counter 2.
const OVER_TWO_ROLLOVERS: [u16; 5] = [30_000, 60_000, 20_000, 50_000, 10_000];

/// The `n`th key of a session.
fn nth(suite: Suite, n: u8) -> MasterKey {
    key(suite, n)
}

/// The packet of `ssrc` numbered `seq` its sender makes under the `n`th key,
/// once it sent the numbers `before`.
fn packet_after(suite: Suite, n: u8, ssrc: u32, before: &[u16], seq: u16) -> Vec<u8> {
    let mut sender = Protector::new(nth(suite, n), one_source());
    for seq in before {
        protected_rtp(&mut sender, &rtp(ssrc, *seq)).expect("protected");
    }
    protected_rtp(&mut sender, &rtp(ssrc, seq)).expect("protected")
}

fn hear(receiver: &mut Unprotector, suite: Suite, n: u8, ssrc: u32) {
    let packet = packet_after(suite, n, ssrc, &[], 7);
    assert_eq!(unprotected_rtp(receiver, &packet), Ok(rtp(ssrc, 7)), "{suite:?} {ssrc:#x}");
}

/// Under each key a peer may start a source of its own: an authentic one takes
/// the place of one no packet of the key came from. A forged one takes none,
/// and a source heard under the key keeps its own.
#[test]
fn a_source_of_a_key_before_gives_up_its_place() {
    for suite in Suite::ALL {
        let mut receiver = Unprotector::new(nth(suite, 1), sources(2));
        hear(&mut receiver, suite, 1, A);
        hear(&mut receiver, suite, 1, B);
        let mut receiver = receiver.rekeyed(nth(suite, 2)).expect("another key");
        assert_eq!(receiver.sources_held(), 2);

        hear(&mut receiver, suite, 2, C);
        assert_eq!(receiver.sources_held(), 2);
        let mut forged = packet_after(suite, 2, D, &[], 7);
        forged[20] ^= 1;
        let refused = unprotected_rtp(&mut receiver, &forged);
        assert_eq!(refused, Err(Refusal::AuthenticationFailed), "a place is left");
        hear(&mut receiver, suite, 2, D);
        assert_eq!(receiver.sources_held(), 2);

        let packet = packet_after(suite, 2, E, &[], 7);
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Err(Refusal::TooManySources));
        for ssrc in [C, D] {
            let replayed = packet_after(suite, 2, ssrc, &[], 7);
            assert_eq!(unprotected_rtp(&mut receiver, &replayed), Err(Refusal::Repeated));
        }
    }
}

/// A forged packet of a new source, RTP or RTCP, costs no source its counter.
#[test]
fn a_forged_packet_takes_no_place() {
    for suite in Suite::ALL {
        let mut receiver = Unprotector::new(nth(suite, 1), one_source());
        let mut sender = Protector::new(nth(suite, 1), one_source());
        for seq in OVER_TWO_ROLLOVERS {
            let packet = protected_rtp(&mut sender, &rtp(A, seq)).expect("protected");
            unprotected_rtp(&mut receiver, &packet).expect("taken");
        }
        let mut receiver = receiver.rekeyed(nth(suite, 2)).expect("another key");
        let mut other = Protector::new(nth(suite, 3), one_source());
        let packet = protected_rtp(&mut other, &rtp(B, 7)).expect("protected");
        let refused = unprotected_rtp(&mut receiver, &packet);
        assert_eq!(refused, Err(Refusal::AuthenticationFailed));
        let packet = protected_rtcp(&mut other, &rtcp(B)).expect("protected");
        let refused = unprotected_rtcp(&mut receiver, &packet);
        assert_eq!(refused, Err(Refusal::AuthenticationFailed));

        let packet = packet_after(suite, 2, A, &OVER_TWO_ROLLOVERS, 10_001);
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 10_001)));
    }
}

/// The first place given up is that of the source silent for the most keys,
/// whichever SSRC is the lower: the other goes on from its counter.
#[test]
fn the_source_silent_for_the_most_keys_goes_first() {
    for suite in Suite::ALL {
        for (heard, silent) in [(A, B), (B, A)] {
            let mut receiver = Unprotector::new(nth(suite, 1), sources(2));
            hear(&mut receiver, suite, 1, silent);
            hear(&mut receiver, suite, 1, heard);
            let mut receiver = receiver.rekeyed(nth(suite, 2)).expect("another key");
            let mut sender = Protector::new(nth(suite, 2), one_source());
            for seq in OVER_TWO_ROLLOVERS {
                let packet = protected_rtp(&mut sender, &rtp(heard, seq)).expect("protected");
                unprotected_rtp(&mut receiver, &packet).expect("taken");
            }
            let mut receiver = receiver.rekeyed(nth(suite, 3)).expect("another key");
            hear(&mut receiver, suite, 3, C);
            let packet = packet_after(suite, 3, heard, &OVER_TWO_ROLLOVERS, 10_001);
            assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(heard, 10_001)));
        }
    }
}

/// A source heard by RTCP alone under the key keeps its place, and its rollover
/// counter with it.
#[test]
fn a_source_heard_by_rtcp_keeps_its_place() {
    for suite in Suite::ALL {
        let mut receiver = Unprotector::new(nth(suite, 1), one_source());
        let mut sender = Protector::new(nth(suite, 1), one_source());
        for seq in OVER_TWO_ROLLOVERS {
            let packet = protected_rtp(&mut sender, &rtp(A, seq)).expect("protected");
            unprotected_rtp(&mut receiver, &packet).expect("taken");
        }
        let mut receiver = receiver.rekeyed(nth(suite, 2)).expect("another key");
        let mut sender = Protector::new(nth(suite, 2), one_source());
        let report = protected_rtcp(&mut sender, &rtcp(A)).expect("protected");
        assert_eq!(unprotected_rtcp(&mut receiver, &report), Ok(rtcp(A)));

        let packet = packet_after(suite, 2, B, &[], 7);
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Err(Refusal::TooManySources));
        let packet = packet_after(suite, 2, A, &OVER_TWO_ROLLOVERS, 10_001);
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 10_001)));
        assert_eq!(unprotected_rtcp(&mut receiver, &report), Err(Refusal::Repeated));
    }
}

/// A report opens a source's place as a packet of media does.
#[test]
fn a_new_source_heard_by_rtcp_takes_the_place_of_one_silent() {
    for suite in Suite::ALL {
        let mut receiver = Unprotector::new(nth(suite, 1), one_source());
        hear(&mut receiver, suite, 1, A);
        let mut receiver = receiver.rekeyed(nth(suite, 2)).expect("another key");
        let mut sender = Protector::new(nth(suite, 2), one_source());
        let report = protected_rtcp(&mut sender, &rtcp(B)).expect("protected");
        assert_eq!(unprotected_rtcp(&mut receiver, &report), Ok(rtcp(B)));
        assert_eq!(receiver.sources_held(), 1);
    }
}

/// A packet taken under a key the session left is not taken again by coming
/// back to it.
#[test]
fn a_receiver_does_not_come_back_to_a_key() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let packet = protected_rtp(&mut sender, &rtp(A, 10)).expect("protected");
        unprotected_rtp(&mut receiver, &packet).expect("taken");
        let receiver = receiver.rekeyed(nth(suite, 2)).expect("another key");
        for between in [None, Some(3)] {
            let last = between.map(|n| receiver.rekeyed(nth(suite, n)).expect("another key"));
            let back = last.as_ref().unwrap_or(&receiver).rekeyed(nth(suite, 1));
            let replayed = back.map(|mut back| unprotected_rtp(&mut back, &packet));
            assert_eq!(replayed, Err(RekeyError::SameKey), "{suite:?}");
        }
    }
}

/// The context of the key before goes on until the answer comes, so a number
/// may be used under it after the new key was opened: coming back to the key
/// would use that number twice (RFC 3711 §9.1).
#[test]
fn a_sender_does_not_come_back_to_a_key() {
    for suite in Suite::ALL {
        let (mut before, _) = ends(suite, 1);
        protected_rtp(&mut before, &rtp(A, 10)).expect("protected");
        let sender = before.rekeyed(nth(suite, 2)).expect("another key");
        protected_rtp(&mut before, &rtp(A, 11)).expect("the first use of 11");

        let mut other = rtp(A, 11);
        other[12] ^= 0xff;
        let back = sender.rekeyed(nth(suite, 1));
        let again = back.map(|mut back| protected_rtp(&mut back, &other));
        assert_eq!(again, Err(RekeyError::SameKey), "{suite:?}");
    }
}

/// The last key a session may take is its 64th. A key it ran under is told
/// from the bound.
#[test]
fn a_session_runs_under_64_keys() {
    assert_eq!(MAX_KEYS, 64);
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        for n in 2..=64 {
            sender = sender.rekeyed(nth(suite, n)).expect("one more key");
            receiver = receiver.rekeyed(nth(suite, n)).expect("one more key");
        }
        let refused = |n| {
            let sent = sender.rekeyed(nth(suite, n)).map(|_| ());
            (sent, receiver.rekeyed(nth(suite, n)).map(|_| ()))
        };
        let (many, same) = (Err(RekeyError::TooManyKeys), Err(RekeyError::SameKey));
        assert_eq!(refused(65), (many, many));
        for n in [1, 2, 63, 64] {
            assert_eq!(refused(n), (same, same), "{n}");
        }
        assert!(sender.holds(&nth(suite, 64)) && !sender.holds(&nth(suite, 63)));
        let packet = protected_rtp(&mut sender, &rtp(A, 1)).expect("the last key serves");
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 1)));
    }
}

/// A counter carried at 0 hides no rollover missed under the new key.
#[test]
fn a_source_carried_at_counter_0_is_found_past_its_rollover() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let packet = protected_rtp(&mut sender, &rtp(A, 20_000)).expect("protected");
        unprotected_rtp(&mut receiver, &packet).expect("taken");
        let mut receiver = receiver.rekeyed(nth(suite, 2)).expect("another key");
        let packet = packet_after(suite, 2, A, &[65_500, 65_535], 14);
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 14)), "{suite:?}");
    }
}

/// A receiver whose caller tells the keys apart runs under any number of them,
/// its source's counter going on; its own key is refused.
#[test]
fn a_receiver_that_is_succeeded_has_no_last_key() {
    for suite in Suite::ALL {
        let mut receiver = Unprotector::new(nth(suite, 0), one_source());
        let mut sender = Protector::new(nth(suite, 0), one_source());
        for seq in OVER_TWO_ROLLOVERS {
            let packet = protected_rtp(&mut sender, &rtp(A, seq)).expect("protected");
            unprotected_rtp(&mut receiver, &packet).expect("taken");
        }
        for n in 1..=100 {
            let same = receiver.succeeded(nth(suite, n - 1)).map(|_| ());
            assert_eq!(same, Err(RekeyError::SameKey));
            receiver = receiver.succeeded(nth(suite, n)).expect("one more key");
        }
        let packet = packet_after(suite, 100, A, &OVER_TWO_ROLLOVERS, 10_001);
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, 10_001)), "{suite:?}");
    }
}

/// An identity is its key's, whatever is stated beside the key, and no other's.
#[test]
fn an_identity_tells_a_key_from_every_other() {
    for suite in Suite::ALL {
        let own = KeyIdentity::of(&nth(suite, 1));
        let named = nth(suite, 1).with_mki(Mki::new(&[9]).expect("an MKI"));
        assert_eq!(own, KeyIdentity::of(&named));
        assert_ne!(own, KeyIdentity::of(&nth(suite, 2)));
        assert_eq!(format!("{own:?}"), "KeyIdentity { .. }");
    }
    let [one, other] =
        [Suite::AeadAes128Gcm, Suite::AesCm128HmacSha1_80].map(|suite| nth(suite, 1));
    assert_ne!(KeyIdentity::of(&one), KeyIdentity::of(&other));
}
