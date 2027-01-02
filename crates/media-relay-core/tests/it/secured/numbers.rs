//! The numbers a source leaves under toward a secured side: its own, and one
//! after the highest sent once it started again.

use media_relay_core::{Component, Side, Unsealed};
use srtp::Suite;

use super::scene::{rtp, Party, Scene, HEADER};
use crate::support::{at_ms, BOB_STATED};

const SUITE: Suite = Suite::AeadAes256Gcm;
const SSRC: u32 = 0x1111;

/// Bob's packet `seq` of `ssrc` at `ms`, as Alice opens it: its number.
fn number(
    (scene, alice): &mut (Scene, Party),
    (ssrc, seq): (u32, u16),
    ms: u64,
) -> Result<u16, Unsealed> {
    let plain = rtp(ssrc, seq, ms);
    let at = (Side::B, Component::Rtp);
    let queued = scene.decided(at, BOB_STATED, &plain, at_ms(ms)).unwrap();
    let heard = alice.opened(&scene.left(queued)?.bytes);
    let sent = u16::from_be_bytes([heard[2], heard[3]]);
    let numbered = rtp(ssrc, sent, ms);
    assert_eq!(heard, numbered, "its number alone may differ");
    assert_eq!(heard[HEADER..], plain[HEADER..]);
    Ok(sent)
}

/// A, B, then A again where it left, past a rollover.
#[test]
fn a_source_that_comes_back_goes_on_where_it_was() {
    let mut call = Scene::alice_secured(SUITE);
    for (ms, source) in (20..).step_by(20).zip([
        (1, 65_534),
        (1, 65_535),
        (1, 0),
        (2, 65_535),
        (2, 0),
        (1, 1),
        (1, 2),
    ]) {
        assert_eq!(number(&mut call, source, ms), Ok(source.1), "{source:?}");
    }
    assert_eq!(number(&mut call, (1, 2), 400), Err(Unsealed::Repeated));
    assert_eq!(number(&mut call, (1, 65_535), 420), Err(Unsealed::Repeated));
}

/// Two sources speak at once, their numbers far apart: each has its own.
#[test]
fn each_source_has_its_own_numbers() {
    let mut call = Scene::alice_secured(SUITE);
    for (ms, step) in (20..).step_by(20).zip(0..20) {
        assert_eq!(number(&mut call, (1, 100 + step), ms), Ok(100 + step));
        assert_eq!(number(&mut call, (2, 40_000 + step), ms), Ok(40_000 + step));
    }
}

/// A late packet whose number was not sent is sent under it.
#[test]
fn a_late_packet_keeps_its_number() {
    let mut call = Scene::alice_secured(SUITE);
    for (ms, seq) in (20..).step_by(20).zip([10, 13, 11, 14]) {
        assert_eq!(number(&mut call, (SSRC, seq), ms), Ok(seq));
    }
}

/// The source starts again at 30,000 under its SSRC, after a silence. Once two
/// numbers in a row confirm it, it goes on from the highest sent, across the
/// wrap, and its late packets keep their places.
#[test]
fn a_source_that_starts_again_is_numbered_on_from_the_highest() {
    let mut call = Scene::alice_secured(SUITE);
    for (ms, seq) in [(20, 65_533), (40, 65_534)] {
        assert_eq!(number(&mut call, (SSRC, seq), ms), Ok(seq));
    }
    assert_eq!(number(&mut call, (SSRC, 30_000), 200), Err(Unsealed::Unconfirmed));
    let after = [(30_001, 65_535), (30_002, 0), (30_005, 3), (30_004, 2), (30_006, 4)];
    for (ms, (seq, sent)) in (220..).step_by(20).zip(after) {
        assert_eq!(number(&mut call, (SSRC, seq), ms), Ok(sent), "{seq}");
    }
    assert_eq!(call.0.report().a.unwrap().counters.unsealed.unconfirmed, 1);
}

/// It starts again at once: what it was is silent for a while first, and then
/// it is heard.
#[test]
fn a_restart_with_no_silence_is_confirmed_in_a_tenth_of_a_second() {
    let mut call = Scene::alice_secured(SUITE);
    assert_eq!(number(&mut call, (SSRC, 50_000), 20), Ok(50_000));
    for (ms, seq) in (40..120).step_by(20).zip(100..) {
        assert_eq!(number(&mut call, (SSRC, seq), ms), Err(Unsealed::Unconfirmed), "{ms}");
    }
    assert_eq!(number(&mut call, (SSRC, 104), 120), Ok(50_001));
    assert_eq!(number(&mut call, (SSRC, 105), 140), Ok(50_002));
}

/// Two sources speak in turns under one SSRC, however the turns fall: the first
/// keeps its numbers, and the other is not sent.
#[test]
fn two_sources_under_one_ssrc_never_run_the_numbering_on() {
    for turn in [1, 2, 3] {
        let mut call = Scene::alice_secured(SUITE);
        let (mut first, mut second) = (1_000, 40_000);
        let mut ms = 20;
        for _ in 0..50 {
            for _ in 0..turn {
                assert_eq!(number(&mut call, (SSRC, first), ms), Ok(first), "turns of {turn}");
                first += 1;
                ms += 10;
            }
            for _ in 0..turn {
                let other = number(&mut call, (SSRC, second), ms);
                assert_eq!(other, Err(Unsealed::Unconfirmed), "turns of {turn}");
                second += 1;
                ms += 10;
            }
        }
    }
}

/// One stray number far from the others, or two that do not follow each
/// other, are no restart.
#[test]
fn a_stray_number_moves_nothing() {
    let mut call = Scene::alice_secured(SUITE);
    assert_eq!(number(&mut call, (SSRC, 100), 20), Ok(100));
    assert_eq!(number(&mut call, (SSRC, 30_000), 200), Err(Unsealed::Unconfirmed));
    assert_eq!(number(&mut call, (SSRC, 50_000), 400), Err(Unsealed::Unconfirmed));
    assert_eq!(number(&mut call, (SSRC, 101), 600), Ok(101));
    assert_eq!(number(&mut call, (SSRC, 50_001), 800), Err(Unsealed::Unconfirmed));
    assert_eq!(number(&mut call, (SSRC, 102), 820), Ok(102));
}
