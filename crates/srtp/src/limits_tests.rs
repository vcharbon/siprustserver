//! What only the crate's own state reaches: the ends of the two index
//! spaces and of a key's budget, the estimate of RFC 3711 appendix A at its
//! edges, the window against a set of indices, and the wipe on drop.

use std::collections::BTreeSet;
use std::num::NonZeroU16;

use proptest::prelude::*;
use rtp_wire::Ssrc;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::budget::Budget;
use crate::index::{first_indices, Recent, Window, REPLAY_WINDOW, SHORT_WINDOW};
use crate::{MasterKey, Protector, Refusal, Suite, Unprotector};

const SOURCE: Ssrc = Ssrc::new(0x5555_0001);
const LAST_SRTP: u64 = (1 << 48) - 1;
const LAST_SRTCP: u32 = (1 << 31) - 1;

fn key(suite: Suite) -> MasterKey {
    MasterKey::new(suite, &[7; 32][..suite.key_len()], &[9; 14][..suite.salt_len()])
        .expect("the suite's lengths")
}

fn ends(suite: Suite) -> (Protector, Unprotector) {
    let one = NonZeroU16::MIN;
    (Protector::new(key(suite), one), Unprotector::new(key(suite), one))
}

fn rtp(seq: u16) -> Vec<u8> {
    let [s0, s1] = seq.to_be_bytes();
    let mut packet = vec![0x80, 0, s0, s1, 0, 0, 0, 160, 0x55, 0x55, 0, 1];
    packet.extend([0xd5; 20]);
    packet
}

fn rtcp() -> Vec<u8> {
    vec![0x80, 201, 0, 1, 0x55, 0x55, 0, 1]
}

fn protect_rtp(sender: &mut Protector, packet: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut buffer = [packet, &[0; 16]].concat();
    sender.protect_rtp(&mut buffer, packet.len()).map(<[u8]>::to_vec)
}

fn protect_rtcp(sender: &mut Protector, packet: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut buffer = [packet, &[0; 20]].concat();
    sender.protect_rtcp(&mut buffer, packet.len()).map(<[u8]>::to_vec)
}

/// RFC 3711 appendix A, each branch at both sides of its edge: the highest
/// index, the sequence number, the index it is.
#[test]
fn appendix_a_estimates_at_its_edges() {
    let after_wraps = |roc: u64, seq: u64| roc << 16 | seq;
    for (highest, seq, index) in [
        (after_wraps(5, 0), 32768, after_wraps(5, 32768)),
        (after_wraps(5, 0), 32769, after_wraps(4, 32769)),
        (after_wraps(5, 32767), 65535, after_wraps(5, 65535)),
        (after_wraps(5, 32766), 65535, after_wraps(4, 65535)),
        (after_wraps(5, 32768), 0, after_wraps(5, 0)),
        (after_wraps(5, 32769), 0, after_wraps(6, 0)),
        (after_wraps(5, 65535), 32767, after_wraps(5, 32767)),
        (after_wraps(5, 65535), 32766, after_wraps(6, 32766)),
        (after_wraps(0, 65535), 0, after_wraps(1, 0)),
    ] {
        assert_eq!(Window::at(highest).estimate(seq), Ok(index), "{highest:#x} {seq}");
    }
    assert_eq!(Window::default().estimate(65535), Ok(65535));
    assert_eq!(Window::at(0).estimate(65535), Err(Refusal::TooOld));
    assert_eq!(Window::at(LAST_SRTP).estimate(0), Err(Refusal::KeyExhausted));
}

/// The indices tried for a source with no packet taken: where the carried
/// counter gives none but counter 0, those of a source never heard.
#[test]
fn the_first_indices_at_their_edges() {
    let counter = |roc: u64, seq: u64| roc << 16 | seq;
    for (seq, carried, tried) in [
        (32_767, None, (32_767, Some(counter(1, 32_767)))),
        (32_768, None, (32_768, None)),
        (100, Some(counter(5, 60_000)), (counter(6, 100), Some(100))),
        (60_001, Some(counter(0, 60_000)), (60_001, None)),
        (65_000, Some(5), (65_000, None)),
        (60_000, Some(LAST_SRTP - 65_535), (60_000 | 0xffff_fffe_0000, Some(60_000))),
        (0, Some(LAST_SRTP), (0, Some(counter(1, 0)))),
        (14, Some(20_000), (14, Some(counter(1, 14)))),
        (32_767, Some(20_000), (32_767, Some(counter(1, 32_767)))),
        (32_768, Some(20_000), (32_768, None)),
    ] {
        assert_eq!(first_indices(seq, carried), tried, "{seq} {carried:?}");
    }
}

/// The last index of a source is used once, and none follows it: the
/// rollover counter does not wrap to 0.
#[test]
fn the_index_of_a_source_ends_at_2_to_the_48() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite);
        sender.sources.take(SOURCE).rtp = Window::at(LAST_SRTP - 1);
        receiver.sources.take(SOURCE).rtp = Window::at(LAST_SRTP - 1);
        let mut last = protect_rtp(&mut sender, &rtp(65535)).expect("the last index");
        let taken = receiver.unprotect_rtp(&mut last).map(<[u8]>::to_vec);
        assert_eq!(taken, Ok(rtp(65535)));
        assert_eq!(protect_rtp(&mut sender, &rtp(0)), Err(Refusal::KeyExhausted));
        assert_eq!(protect_rtp(&mut sender, &rtp(65535)), Err(Refusal::Repeated));
        let mut next = [rtp(0), vec![0; suite.rtp_overhead()]].concat();
        assert_eq!(receiver.unprotect_rtp(&mut next), Err(Refusal::KeyExhausted));
    }
}

/// The last SRTCP index is 2^31 - 1, and a sender never wraps it to 0 nor
/// into the E flag.
#[test]
fn the_srtcp_index_ends_at_2_to_the_31() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite);
        sender.sources.take(SOURCE).next_rtcp = LAST_SRTCP;
        let mut last = protect_rtcp(&mut sender, &rtcp()).expect("the last index");
        assert_eq!(receiver.unprotect_rtcp(&mut last), Ok(&rtcp()[..]));
        assert_eq!(protect_rtcp(&mut sender, &rtcp()), Err(Refusal::KeyExhausted));
        assert!(protect_rtp(&mut sender, &rtp(1)).is_ok(), "the budget is not the reason");
    }
}

/// RFC 3711 §9.2: 2^48 SRTP or 2^31 SRTCP packets, whichever comes first,
/// retire the key for both kinds and in both directions.
#[test]
fn a_used_up_budget_retires_the_key() {
    for suite in Suite::ALL {
        for spent in [(LAST_SRTP, 0), (0, u64::from(LAST_SRTCP))] {
            let last_is_rtp = spent.0 > 0;
            let (mut sender, mut receiver) = ends(suite);
            let (mut other, _) = ends(suite);
            sender.session.budget = Budget::spent(spent.0, spent.1);
            receiver.session.budget = Budget::spent(spent.0, spent.1);
            if last_is_rtp {
                let mut last = protect_rtp(&mut sender, &rtp(1)).expect("the last packet");
                assert!(receiver.unprotect_rtp(&mut last).is_ok());
            } else {
                let mut last = protect_rtcp(&mut sender, &rtcp()).expect("the last packet");
                assert!(receiver.unprotect_rtcp(&mut last).is_ok());
            }
            assert_eq!(protect_rtp(&mut sender, &rtp(2)), Err(Refusal::KeyExhausted));
            assert_eq!(protect_rtcp(&mut sender, &rtcp()), Err(Refusal::KeyExhausted));
            let mut good = protect_rtp(&mut other, &rtp(2)).expect("another context");
            assert_eq!(receiver.unprotect_rtp(&mut good), Err(Refusal::KeyExhausted));
            let mut good = protect_rtcp(&mut other, &rtcp()).expect("another context");
            assert_eq!(receiver.unprotect_rtcp(&mut good), Err(Refusal::KeyExhausted));
        }
    }
}

/// A step from the highest index: mostly near it, now and then past the
/// whole window either way.
fn step() -> impl Strategy<Value = i64> {
    prop_oneof![4 => -80_i64..80, 2 => -1100_i64..1100, 1 => -5000_i64..5000]
}

/// A window of `WORDS` words answers as the set of every index taken does.
fn is_the_set_of_indices_taken<const WORDS: usize>(
    first: u64,
    steps: &[i64],
    len: u64,
) -> Result<(), TestCaseError> {
    let mut window = Recent::<WORDS>::default();
    let mut taken = BTreeSet::new();
    let mut index = first;
    for step in steps {
        let expected = match taken.last().copied() {
            Some(highest) if index + len <= highest => Err(Refusal::TooOld),
            _ if taken.contains(&index) => Err(Refusal::Repeated),
            _ => Ok(()),
        };
        prop_assert_eq!(window.check(index), expected);
        if expected.is_ok() {
            window.take(index);
            taken.insert(index);
        }
        let highest = taken.last().copied().unwrap_or(index);
        index = highest.saturating_add_signed(*step);
    }
    Ok(())
}

proptest! {
    #[test]
    fn the_window_is_the_set_of_indices_taken(
        first in 0_u64..10_000,
        steps in prop::collection::vec(step(), 1..200),
    ) {
        is_the_set_of_indices_taken::<16>(first, &steps, REPLAY_WINDOW)?;
        is_the_set_of_indices_taken::<2>(first, &steps, SHORT_WINDOW)?;
    }
}

/// The libraries wipe the states this crate keeps, and `Zeroizing` its own
/// arrays: a feature turned off, or a type swapped, fails to build here.
#[test]
fn every_kept_key_is_of_a_type_wiped_on_drop() {
    fn wiped<T: ZeroizeOnDrop>() -> bool {
        core::mem::needs_drop::<T>()
    }
    assert!(wiped::<aes::Aes128Enc>());
    assert!(wiped::<aes::Aes256Enc>());
    assert!(wiped::<aes_gcm::AesGcm<aes::Aes128Enc, aes_gcm::aead::consts::U12>>());
    assert!(wiped::<aes_gcm::AesGcm<aes::Aes256Enc, aes_gcm::aead::consts::U12>>());
    assert!(wiped::<<sha1::Sha1 as hmac::digest::block_api::CoreProxy>::Core>());
    assert!(wiped::<Zeroizing<[u8; 32]>>());
}
