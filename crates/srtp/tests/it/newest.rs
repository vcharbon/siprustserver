//! What a receiver says of the place of a packet it took among those of its
//! source, and a loss longer than the sequence number tells.

use srtp::{Protector, Refusal, Suite, Unprotector};

use crate::common::{
    ends, key, one_source, protected_rtcp, protected_rtp, rtcp, rtp, sources, unprotected_rtp,
};

const SOURCE: u32 = 0x1111;
const ANOTHER: u32 = 0x2222;

fn newest_rtp(receiver: &mut Unprotector, packet: &[u8]) -> bool {
    receiver.take_rtp(&mut packet.to_vec()).expect("taken").newest
}

fn newest_rtcp(receiver: &mut Unprotector, packet: &[u8]) -> bool {
    receiver.take_rtcp(&mut packet.to_vec()).expect("taken").newest
}

#[test]
fn a_late_packet_is_not_the_newest_of_its_source() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 2);
        let sent: Vec<_> = [65_534, 65_535, 0, 1]
            .map(|seq| protected_rtp(&mut sender, &rtp(SOURCE, seq)).expect("protected"))
            .into();
        let other = protected_rtp(&mut sender, &rtp(ANOTHER, 7)).expect("protected");

        assert!(newest_rtp(&mut receiver, &sent[0]), "{suite:?}: the source's first");
        assert!(newest_rtp(&mut receiver, &sent[3]), "{suite:?}: past the rollover");
        assert!(!newest_rtp(&mut receiver, &sent[1]), "{suite:?}: from before the rollover");
        assert!(!newest_rtp(&mut receiver, &sent[2]), "{suite:?}: late by one");
        assert!(newest_rtp(&mut receiver, &other), "{suite:?}: another source's first");
    }
}

#[test]
fn a_late_rtcp_packet_is_not_the_newest_and_rtp_says_nothing_of_it() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let reports: Vec<_> = (0..3)
            .map(|_| protected_rtcp(&mut sender, &rtcp(SOURCE)).expect("protected"))
            .collect();
        let media = protected_rtp(&mut sender, &rtp(SOURCE, 900)).expect("protected");

        assert!(newest_rtp(&mut receiver, &media), "{suite:?}");
        assert!(newest_rtcp(&mut receiver, &reports[1]), "{suite:?}: the first heard");
        assert!(!newest_rtcp(&mut receiver, &reports[0]), "{suite:?}: late by one");
        assert!(newest_rtcp(&mut receiver, &reports[2]), "{suite:?}");
    }
}

/// The source, its number 1 heard and the `lost` after it not, and the packet
/// it sends next.
fn after_a_loss(suite: Suite, lost: u32) -> (Protector, Unprotector, Result<Vec<u8>, Refusal>) {
    let (mut sender, mut receiver) = ends(suite, 1);
    let first = protected_rtp(&mut sender, &rtp(SOURCE, 1)).expect("protected");
    unprotected_rtp(&mut receiver, &first).expect("taken");
    for number in 2..2 + lost {
        protected_rtp(&mut sender, &rtp(SOURCE, number as u16)).expect("protected");
    }
    let next = protected_rtp(&mut sender, &rtp(SOURCE, (2 + lost) as u16)).expect("protected");
    let heard = unprotected_rtp(&mut receiver, &next);
    (sender, receiver, heard)
}

/// The rollover counter is told from the number alone: of a loss of half the
/// numbers it is guessed wrong, and no later packet sets it right.
#[test]
fn a_loss_is_survived_up_to_half_the_sequence_numbers() {
    for suite in Suite::ALL {
        let (.., heard) = after_a_loss(suite, 65_533 + (1 << 15));
        assert_eq!(heard, Err(Refusal::AuthenticationFailed), "{suite:?}");
        let (.., heard) = after_a_loss(suite, (1 << 15) - 1);
        assert_eq!(heard, Ok(rtp(SOURCE, (1 << 15) + 1)), "{suite:?}");
    }
}

/// A new key that carries the counters on carries the wrong guess on too; one
/// whose counters start again is heard.
#[test]
fn past_the_bound_a_source_is_heard_again_once_its_counters_start_again() {
    let suite = Suite::AeadAes256Gcm;
    let (sender, mut receiver, heard) = after_a_loss(suite, 2 * 65_536 + 1_000);
    assert_eq!(heard, Err(Refusal::AuthenticationFailed));

    let mut onward = sender.rekeyed(key(suite, 90)).expect("rekeyed");
    let packet = protected_rtp(&mut onward, &rtp(SOURCE, 1_003)).expect("protected");
    let mut under = receiver.rekeyed(key(suite, 90)).expect("rekeyed");
    assert_eq!(unprotected_rtp(&mut under, &packet), Err(Refusal::AuthenticationFailed));

    let mut anew = Protector::new(key(suite, 91), one_source());
    let packet = protected_rtp(&mut anew, &rtp(SOURCE, 1_003)).expect("protected");
    receiver = receiver.rekeyed(key(suite, 91)).expect("rekeyed");
    assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(SOURCE, 1_003)));
}

/// A receiver opens on a key its caller keeps; the sender takes its own.
#[test]
fn a_receiver_opens_on_a_key_it_borrows() {
    let suite = Suite::AeadAes128Gcm;
    let held = key(suite, 1);
    let (mut sender, _) = ends(suite, 1);
    let packet = protected_rtp(&mut sender, &rtp(SOURCE, 5)).expect("protected");
    let mut receiver = Unprotector::new(&held, sources(1));
    assert!(receiver.holds(&held));
    assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(SOURCE, 5)));
}
