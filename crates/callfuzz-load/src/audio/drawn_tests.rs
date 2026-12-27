//! What is drawn on a call's audio, held to what makes it judged: stretches
//! long enough to be missed, digits inside their talk, each word drawn alone,
//! and values on both sides of the limits a receiver keeps.

use callfuzz::dims::{Draw as How, TABLE};

use super::*;

const SEEDS: std::ops::Range<u64> = 0..2_000;
const ALL: Admits = Admits { digits: true, acts: true };
const NO_DIGITS: Admits = Admits { digits: false, ..ALL };

/// Every rate at 0 but `dim`'s at 100.
fn only(dim: Dim) -> FuzzConfig {
    TABLE.iter().fold(FuzzConfig::default(), |c, row| c.with(row.dim, 0)).with(dim, 100)
}

fn audio_dims() -> impl Iterator<Item = Dim> {
    TABLE.iter().filter(|row| matches!(row.draw, How::Audio)).map(|row| row.dim)
}

/// Each talk of `said` that another follows, beside the one after it.
fn turns(said: &Said) -> impl Iterator<Item = (&Talk, &Talk)> {
    said.talks.iter().zip(said.talks.iter().skip(1))
}

#[test]
fn a_word_drawn_alone_names_itself_alone_and_every_word_is_drawn() {
    for dim in audio_dims() {
        for seed in 0..50 {
            let drawn = Drawn::of(seed, &only(dim), ALL);
            assert_eq!(drawn.held(u64::MAX, |_| true), [dim.row().word], "{seed}: {drawn}");
        }
    }
    let nothing = only(Dim::Cancel);
    assert_eq!(Drawn::of(1, &nothing, ALL).to_string(), "audio plain");
}

/// Past the 500 ms the judgement fails on, whatever comes together.
#[test]
fn every_stretch_of_talk_is_long_enough_to_be_missed() {
    let every = audio_dims().fold(FuzzConfig::default(), |config, dim| config.with(dim, 100));
    for seed in SEEDS {
        let drawn = Drawn::of(seed, &every, ALL);
        for said in &drawn.parties {
            for (talk, next) in turns(said) {
                let until_ms = talk.until_ms.expect("another follows");
                assert!(until_ms >= talk.from_ms + 1200 && next.from_ms >= until_ms, "{drawn}");
            }
            let last = said.talks.last().unwrap();
            assert_eq!(last.until_ms, None);
            assert!(drawn.lasts_ms() >= last.from_ms + 1200, "{drawn}");
        }
        assert!(drawn.lasts_ms() < 30_000, "under a keepalive: {drawn}");
    }
}

/// A digit cut by the talk after it, or by the call's end, is heard by chance.
#[test]
fn a_digit_ends_inside_its_talk_and_apart_from_the_next() {
    let every = audio_dims().fold(FuzzConfig::default(), |config, dim| config.with(dim, 100));
    let (mut short, mut long) = (0, 0);
    for seed in SEEDS {
        let drawn = Drawn::of(seed, &every, ALL);
        for talk in drawn.parties.iter().flat_map(|said| &said.talks) {
            let until_ms = talk.until_ms.unwrap_or(drawn.lasts_ms()) - talk.from_ms;
            let ends = talk.digits.iter().map(|digit| digit.at_ms + digit.lasts_ms);
            let starts = talk.digits.iter().skip(1).map(|digit| digit.at_ms);
            for (end, next) in ends.zip(starts.chain([until_ms - 100])) {
                assert!(end + 100 <= next, "{drawn}");
            }
            short += talk.digits.iter().filter(|digit| digit.lasts_ms == 40).count();
            long += talk.digits.iter().filter(|digit| digit.lasts_ms >= 1000).count();
        }
    }
    assert!(short > 100 && long > 100, "{short} short, {long} long");
    let unbound = Drawn::of(1, &only(Dim::Digits), NO_DIGITS);
    assert_eq!(unbound.to_string(), "audio plain", "no party dials what the other does not bind");
}

/// Both sides of a receiver's limits (RFC 3550 §A.1: 3000 packets ahead, 100
/// behind) and of the judge's 1 s, and each field's wrap within the call.
#[test]
fn the_leaps_drawn_stand_on_both_sides_of_each_limit() {
    let mut leaps = Vec::new();
    let mut wraps = [0; 2];
    for seed in SEEDS {
        for said in &Drawn::of(seed, &only(Dim::Leap), ALL).parties {
            leaps.extend(said.talks.iter().filter_map(|talk| talk.continues));
            assert!(!said.numbers_cleanly());
            wraps[0] += usize::from(said.opening.seq > u16::MAX - 50);
            wraps[1] += usize::from(said.opening.timestamp > u32::MAX - 50 * 160);
        }
    }
    let drew = |holds: fn(i64, i16) -> bool| {
        leaps.iter().any(|leap| holds(leap.timestamp_leap_us / 1_000_000, leap.sequence_leap))
    };
    assert!(drew(|_, seq| seq == 3000) && drew(|_, seq| seq == 3001) && drew(|_, seq| seq == -101));
    assert!(drew(|s, seq| s == 1 && seq == 0) && drew(|s, _| s == -1) && drew(|s, _| s > 10_000));
    assert!(wraps.iter().all(|wraps| *wraps > 1000), "{wraps:?}");
}

/// A party that made no leap is one whose listener may be held to clean
/// numbering: not one whose silence its timestamp does not count.
#[test]
fn only_a_leap_and_an_uncounted_silence_break_the_numbering() {
    for dim in audio_dims().filter(|dim| *dim != Dim::Leap) {
        for seed in 0..200 {
            let drawn = Drawn::of(seed, &only(dim), ALL);
            let uncounted = drawn.to_string().contains("uncounted");
            let clean = drawn.parties.iter().all(Said::numbers_cleanly);
            assert_eq!(clean, !uncounted, "{seed}: {drawn}");
        }
    }
}

/// Of the calls that hold their audio's events at the default rates, most
/// hold one to three.
#[test]
fn most_calls_hold_one_to_three_events_by_default() {
    let held =
        |seed| Drawn::of(seed, &FuzzConfig::default(), NO_DIGITS).held(u64::MAX, |_| true).len();
    let calls = SEEDS.filter(|seed| (1..=3).contains(&held(*seed))).count();
    assert!(calls * 10 > SEEDS.count() * 6, "{calls}");
}

#[test]
fn what_falls_after_the_end_is_not_held() {
    let drawn = Drawn::of(3, &only(Dim::Silence), ALL);
    assert!(drawn.held(1_000, |_| false).is_empty(), "{drawn}");
    assert_eq!(drawn.held(20_000, |_| false), ["silence"]);
}

/// Either party's, whatever each of its variants is drawn with; none on a call
/// that admits none.
#[test]
fn every_kind_of_move_is_drawn() {
    let config = only(Dim::Move);
    let drawn: Vec<String> = SEEDS.map(|n| Drawn::of(n, &config, ALL).to_string()).collect();
    let both = |word: &str| {
        ["alice:move(", "bob:move("]
            .iter()
            .all(|who| drawn.iter().any(|text| text.contains(who) && text.contains(word)))
    };
    for word in ["held first", "refused", "same source", "new source", "old port on"] {
        assert!(both(word), "{word}");
    }
    let none = Admits { acts: false, ..ALL };
    for dim in [Dim::Move, Dim::Refer] {
        assert_eq!(Drawn::of(1, &only(dim), none).to_string(), "audio plain");
    }
}
