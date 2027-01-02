//! The half-band filter measured by tones, each way.

use std::f64::consts::TAU;

use media_codec::{Doubler, Halver};
use proptest::collection::vec;
use proptest::prelude::*;

/// A tone of `hz` at the rate `rate`, `len` samples of amplitude `peak`.
fn tone(hz: f64, rate: f64, peak: f64, len: usize) -> Vec<i16> {
    (0..len).map(|n| (peak * (TAU * hz * n as f64 / rate).sin()).round() as i16).collect()
}

/// The amplitude of the part of `pcm` at `hz`, its start left out.
fn amplitude(pcm: &[i16], hz: f64, rate: f64) -> f64 {
    let settled = &pcm[pcm.len() / 5..];
    let (mut re, mut im) = (0.0, 0.0);
    for (n, s) in settled.iter().enumerate() {
        let angle = TAU * hz * n as f64 / rate;
        re += f64::from(*s) * angle.cos();
        im += f64::from(*s) * angle.sin();
    }
    2.0 * re.hypot(im) / settled.len() as f64
}

fn db(ratio: f64) -> f64 {
    20.0 * ratio.log10()
}

fn halved(wide: &[i16]) -> Vec<i16> {
    let mut narrow = vec![0; wide.len() / 2];
    assert_eq!(Halver::new().halve(wide, &mut narrow), narrow.len());
    narrow
}

fn doubled(narrow: &[i16]) -> Vec<i16> {
    let mut wide = vec![0; narrow.len() * 2];
    assert_eq!(Doubler::new().double(narrow, &mut wide), wide.len());
    wide
}

const PEAK: f64 = 16_000.0;

/// Each measured over whole periods: every tone is a multiple of 50 Hz, and
/// the settled part is a second.
const SECOND_AND_A_QUARTER: [usize; 2] = [10_000, 20_000];

#[test]
fn the_telephone_band_passes_both_ways_unchanged() {
    let [narrow, wide] = SECOND_AND_A_QUARTER;
    for hz in (50..=3_400).step_by(50).map(f64::from) {
        let down = amplitude(&halved(&tone(hz, 16e3, PEAK, wide)), hz, 8e3);
        let up = amplitude(&doubled(&tone(hz, 8e3, PEAK, narrow)), hz, 16e3);
        for gain in [down, up].map(|a| db(a / PEAK)) {
            assert!(gain.abs() < 0.01, "{hz} Hz: {gain} dB");
        }
    }
}

/// Above 4 kHz, halved, a tone folds to 8 kHz less its own; doubled, one
/// leaves an image at 16 kHz less its own.
#[test]
fn what_would_fold_or_mirror_is_60_db_down() {
    let [narrow, wide] = SECOND_AND_A_QUARTER;
    for hz in (4_600..8_000).step_by(50).map(f64::from) {
        let folded = amplitude(&halved(&tone(hz, 16e3, PEAK, wide)), 8e3 - hz, 8e3);
        assert!(db(folded / PEAK) < -60.0, "{hz} Hz folds at {} dB", db(folded / PEAK));
        let low = 8e3 - hz;
        let image = amplitude(&doubled(&tone(low, 8e3, PEAK, narrow)), hz, 16e3);
        assert!(db(image / PEAK) < -60.0, "{low} Hz mirrors at {} dB", db(image / PEAK));
    }
}

/// The full-scale square waves overshoot in the filter: an overshoot that
/// wrapped would turn up at the other end of the range.
#[test]
fn full_scale_saturates_and_never_wraps() {
    let square = |half: usize, len: usize| -> Vec<i16> {
        (0..len).map(|n| if (n / half).is_multiple_of(2) { i16::MAX } else { i16::MIN }).collect()
    };
    for half in [16, 40, 200] {
        let halved = halved(&square(half * 2, 6_400));
        let doubled = doubled(&square(half, 3_200));
        for (name, pcm, half, delay) in
            [("halved", halved, half, 11), ("doubled", doubled, half * 2, 23)]
        {
            assert!(pcm.contains(&i16::MAX) && pcm.contains(&i16::MIN), "{name}: it saturates");
            for (n, s) in pcm.iter().enumerate().skip(delay + 4) {
                let (place, turn) = ((n - delay) % half, (n - delay) / half);
                if (4..half - 4).contains(&place) {
                    assert_eq!(*s > 0, turn % 2 == 0, "{name}, half {half}, at {n}: {s}");
                }
            }
        }
    }
}

proptest! {
    /// A stream cut into packets anywhere comes out as it does whole.
    #[test]
    fn packets_join_with_no_seam(pcm in vec(any::<i16>(), 2..400), cut in any::<usize>()) {
        let pcm = &pcm[..pcm.len() & !1];
        let cut = (cut % pcm.len()) & !1;
        let (mut halver, mut doubler) = (Halver::default(), Doubler::default());
        let (mut narrow, mut wide) = (vec![0; pcm.len() / 2], vec![0; pcm.len() * 2]);
        halver.halve(&pcm[..cut], &mut narrow);
        halver.halve(&pcm[cut..], &mut narrow[cut / 2..]);
        doubler.double(&pcm[..cut], &mut wide);
        doubler.double(&pcm[cut..], &mut wide[cut * 2..]);
        prop_assert_eq!((narrow, wide), (halved(pcm), doubled(pcm)));
    }
}

#[test]
fn a_short_room_takes_what_it_holds() {
    let mut out = [7; 3];
    assert_eq!(Halver::new().halve(&[100; 5], &mut out), 2);
    assert_eq!(out[2], 7);
    assert_eq!(Doubler::new().double(&[100; 5], &mut out), 2);
    assert_eq!(out[2], 7);
}

/// The gain at 0 Hz is a little under 1: a sum cut instead of rounded would
/// take each positive level down by one.
#[test]
fn a_steady_level_is_kept_to_the_bit() {
    for level in (-100..=100).step_by(7) {
        assert_eq!(halved(&[level; 200]).last(), Some(&level));
        assert_eq!(doubled(&[level; 200])[300..], [level; 100]);
    }
}
