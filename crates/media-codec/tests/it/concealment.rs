//! What a decoder puts in a hole of the stream, and how the sound comes back.

use std::f64::consts::TAU;
use std::ops::Range;

use media_codec::{Codec, Decoder, Params, Rate, G722, PCMA};

/// A codec at its rate, and that rate in samples a millisecond.
const CODECS: [(&dyn Codec, Rate, usize); 2] =
    [(&PCMA, Rate::Hz8000, 8), (&G722, Rate::Hz16000, 16)];

const PACKET_MS: usize = 20;

fn decoder(codec: &dyn Codec, rate: Rate) -> Box<dyn Decoder> {
    codec.decoder(&Params::default(), rate).unwrap()
}

/// What `codec` plays of `pcm`, in packets of 20 ms, the packets of `hole`
/// lost: with the hole in one call, and no more of it than is concealed.
fn played(codec: &dyn Codec, rate: Rate, pcm: &[i16], hole: Range<usize>) -> Vec<i16> {
    let len = PACKET_MS * rate.per_ms();
    let mut encoder = codec.encoder(&Params::default(), rate).unwrap();
    let mut decoder = decoder(codec, rate);
    let mut heard = Vec::new();
    for (n, packet) in pcm.chunks_exact(len).enumerate() {
        let (mut payload, mut out) = (vec![0; len], vec![0; len * hole.len().max(1)]);
        let octets = encoder.encode(packet, &mut payload).unwrap();
        let written = if n == hole.start && !hole.is_empty() {
            decoder.lost(len * hole.len(), None, &mut out);
            out.len()
        } else if hole.contains(&n) {
            continue;
        } else {
            decoder.decode(&payload[..octets], &mut out).unwrap()
        };
        heard.extend_from_slice(&out[..written]);
    }
    heard
}

/// `ms` of a voice of four harmonics at `pitch`, its level `level(ms)`.
fn voice(pitch: f64, per_ms: usize, ms: usize, level: impl Fn(f64) -> f64) -> Vec<i16> {
    (0..ms * per_ms)
        .map(|n| {
            let at = n as f64 / per_ms as f64;
            let turn = TAU * pitch * at / 1e3;
            let sum: f64 = (1..=4).map(|h| (turn * f64::from(h)).sin() / f64::from(h)).sum();
            (sum * level(at)).round().clamp(-32_768.0, 32_767.0) as i16
        })
        .collect()
}

/// The correlation of `a` and `b`, 1 where one is the other at any level.
fn likeness(a: &[i16], b: &[i16]) -> f64 {
    let sum = |x: &[i16], y: &[i16]| -> f64 {
        x.iter().zip(y).map(|(x, y)| f64::from(*x) * f64::from(*y)).sum()
    };
    sum(a, b) / (sum(a, a) * sum(b, b)).sqrt()
}

fn power(pcm: &[i16]) -> f64 {
    pcm.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / pcm.len() as f64
}

fn steepest(pcm: &[i16]) -> i32 {
    pcm.windows(2).map(|w| (i32::from(w[1]) - i32::from(w[0])).abs()).max().unwrap()
}

#[test]
fn a_pitch_of_50_to_400_hz_goes_on_through_the_hole() {
    for (codec, rate, per_ms) in CODECS {
        for pitch in (50..=400).step_by(10).map(f64::from) {
            let pcm = voice(pitch, per_ms, 200, |_| 6_000.0);
            let hole = 100 * per_ms..140 * per_ms;
            let whole = &played(codec, rate, &pcm, 0..0)[hole.clone()];
            let made = &played(codec, rate, &pcm, 5..7)[hole];
            let first = ..10 * per_ms;
            let (alike, later) = (likeness(&whole[first], &made[first]), likeness(whole, made));
            assert!(alike > 0.97, "{} at {pitch} Hz: {alike} in 10 ms", codec.name());
            assert!(later > 0.9, "{} at {pitch} Hz: {later} in 40 ms", codec.name());
            let level = power(&made[first]) / power(&whole[first]);
            assert!((0.8..1.25).contains(&level), "{} at {pitch} Hz: {level}", codec.name());
        }
    }
}

#[test]
fn a_hole_fades_to_silence_at_60_ms_and_no_more_is_made() {
    for (codec, rate, per_ms) in CODECS {
        let pcm = voice(125.0, per_ms, 100, |_| 6_000.0);
        let mut encoder = codec.encoder(&Params::default(), rate).unwrap();
        let mut decoder = decoder(codec, rate);
        let (mut payload, mut out) = (vec![0; pcm.len()], vec![0; 200 * per_ms]);
        let octets = encoder.encode(&pcm, &mut payload).unwrap();
        decoder.decode(&payload[..octets], &mut out).unwrap();

        out.fill(7);
        assert_eq!(decoder.lost(200 * per_ms, None, &mut out), 60 * per_ms);
        assert!(out[60 * per_ms..].iter().all(|s| *s == 7), "the rest is not written");
        let levels: Vec<f64> = (0..6)
            .map(|n| power(&out[n * 10 * per_ms..(n + 1) * 10 * per_ms]).sqrt())
            .map(|level| level / power(&pcm).sqrt())
            .collect();
        for (n, (level, wanted)) in levels.iter().zip([1.0, 0.9, 0.7, 0.5, 0.3, 0.1]).enumerate() {
            assert!((level - wanted).abs() < 0.13, "{}: {levels:?} at {n}", codec.name());
        }
        assert!(out[59 * per_ms..60 * per_ms].iter().all(|s| s.abs() < 300));
        assert_eq!(decoder.lost(20 * per_ms, None, &mut out), 0, "the hole is at its end");
    }
}

/// The level doubles in 20 ms, so the last period before the hole is lower
/// than where it left, and the hole's sound is at 40 % where it ends.
#[test]
fn neither_end_of_a_hole_clicks() {
    for (codec, rate, per_ms) in CODECS {
        for (pitch, full) in [
            (70.0, 2_000.0),
            (103.0, 2_000.0),
            (170.0, 2_000.0),
            (170.0, 5_500.0),
            (310.0, 2_000.0),
        ] {
            for first in 2..8 {
                let start = (first * PACKET_MS) as f64;
                let swell = |at: f64| full * ((at - start) / 20.0).min(1.0).exp2();
                let pcm = voice(pitch, per_ms, 300, swell);
                let whole = played(codec, rate, &pcm, 0..0);
                let holed = played(codec, rate, &pcm, first..first + 2);
                let (most, step) = (steepest(&whole), steepest(&holed));
                assert!(
                    f64::from(step) < 1.2 * f64::from(most),
                    "{} at {pitch} Hz, packet {first}: {step}, {most} unbroken",
                    codec.name()
                );
            }
        }
    }
}

/// A rise of 400 a millisecond up to the hole has no pitch. The shortest
/// period stands for one, 2000 lower where it starts than where it ends.
#[test]
fn what_is_repeated_joins_itself() {
    for (codec, rate, per_ms) in CODECS {
        let rise = |n: usize| (n as f64 / per_ms as f64 - 80.0).clamp(0.0, 20.0) * 400.0;
        let pcm: Vec<i16> = (0..200 * per_ms).map(|n| rise(n) as i16).collect();
        let step = steepest(&played(codec, rate, &pcm, 5..7));
        assert!(step < 600, "{}: {step}", codec.name());
    }
}

/// A hole of 20 ms, its return blended over packets of 2 ms as over one.
#[test]
fn the_return_goes_on_over_short_packets() {
    for (codec, rate, per_ms) in CODECS {
        let pcm = voice(125.0, per_ms, 100, |_| 6_000.0);
        let back = voice(190.0, per_ms, 20, |_| 9_000.0);
        let heard_in = |packet: usize| {
            let mut encoder = codec.encoder(&Params::default(), rate).unwrap();
            let mut decoder = decoder(codec, rate);
            let (mut payload, mut out) = (vec![0; pcm.len()], vec![0; pcm.len()]);
            let octets = encoder.encode(&pcm, &mut payload).unwrap();
            decoder.decode(&payload[..octets], &mut out).unwrap();
            decoder.lost(20 * per_ms, None, &mut out);
            let mut heard = Vec::new();
            for packet in back.chunks(packet * per_ms) {
                let octets = encoder.encode(packet, &mut payload).unwrap();
                let written = decoder.decode(&payload[..octets], &mut out).unwrap();
                heard.extend_from_slice(&out[..written]);
            }
            heard
        };
        assert_eq!(heard_in(2), heard_in(20), "{}", codec.name());
    }
}

#[test]
fn a_decoder_reset_repeats_nothing_of_the_stream_before() {
    for (codec, rate, per_ms) in CODECS {
        let pcm = voice(125.0, per_ms, 100, |_| 6_000.0);
        let mut payload = vec![0; pcm.len()];
        let mut encoder = codec.encoder(&Params::default(), rate).unwrap();
        let octets = encoder.encode(&pcm, &mut payload).unwrap();
        let after = |used: bool| {
            let mut decoder = decoder(codec, rate);
            let mut out = vec![0; pcm.len()];
            if used {
                decoder.decode(&payload[..octets], &mut out).unwrap();
                decoder.lost(20 * per_ms, None, &mut out);
                decoder.reset();
            }
            let hole = decoder.lost(20 * per_ms, None, &mut out);
            assert!(out[..hole].iter().all(|s| *s == 0), "{}: no sound before", codec.name());
            decoder.decode(&payload[..octets], &mut out).unwrap();
            out
        };
        assert_eq!(after(true), after(false), "{}", codec.name());
    }
}

/// Two holes with a packet between them: the second repeats what was played
/// in the first too.
#[test]
fn a_hole_soon_after_another_goes_on_from_what_was_played() {
    for (codec, rate, per_ms) in CODECS {
        let pcm = voice(130.0, per_ms, 200, |_| 6_000.0);
        let len = PACKET_MS * per_ms;
        let mut encoder = codec.encoder(&Params::default(), rate).unwrap();
        let (mut holed, mut unbroken) = (decoder(codec, rate), decoder(codec, rate));
        let (mut heard, mut whole) = (vec![0; pcm.len()], vec![0; pcm.len()]);
        let mut payload = vec![0; len];
        for (n, packet) in pcm.chunks_exact(len).enumerate() {
            let octets = encoder.encode(packet, &mut payload).unwrap();
            let place = n * len..(n + 1) * len;
            unbroken.decode(&payload[..octets], &mut whole[place.clone()]).unwrap();
            match n {
                5 => holed.lost(len, None, &mut heard[place]),
                7 => holed.lost(2 * len, None, &mut heard[place.start..place.end + len]),
                8 => continue,
                _ => holed.decode(&payload[..octets], &mut heard[place]).unwrap(),
            };
        }
        let second = 7 * len..9 * len;
        let alike = likeness(&whole[second.clone()], &heard[second]);
        assert!(alike > 0.9, "{}: {alike}", codec.name());

        holed.lost(20 * per_ms, None, &mut heard);
        holed.decode(&payload[..(payload.len() / 10) & !1], &mut heard).unwrap();
        let again = holed.lost(60 * per_ms, None, &mut heard);
        assert_eq!(again, 60 * per_ms, "{}: a hole of its own, whole", codec.name());
    }
}

/// Bumps 10 ms apart, each of its own height: the hole plays the last one,
/// the last two, then the last three in their order.
#[test]
fn a_longer_hole_repeats_more_periods() {
    for (codec, rate, per_ms) in CODECS {
        let bump = |ms: usize| [3_000.0, 4_000.0, 5_000.0][(ms / 10).saturating_sub(7).min(2)];
        let pcm: Vec<i16> = (0..200 * per_ms)
            .map(|n| {
                let from_middle = (n % (10 * per_ms)) as f64 / per_ms as f64 - 5.0;
                let shape = 0.5 + 0.5 * (TAU * from_middle / 3.0).cos();
                if from_middle.abs() < 1.5 {
                    (bump(n / per_ms) * shape) as i16
                } else {
                    0
                }
            })
            .collect();
        let made = &played(codec, rate, &pcm, 5..8)[100 * per_ms..160 * per_ms];
        let heights = made.chunks_exact(10 * per_ms).map(|p| f64::from(*p.iter().max().unwrap()));
        let wanted = [5_000.0, 0.9 * 4_000.0, 0.7 * 3_000.0, 0.5 * 4_000.0, 0.3 * 5_000.0];
        for (n, (height, wanted)) in heights.zip(wanted).enumerate() {
            let off = (height - wanted).abs() / wanted;
            assert!(off < 0.1, "{}, period {n}: {height}, not {wanted}", codec.name());
        }
    }
}

/// After 60 ms the sound rises over 10 ms, far longer than a quarter of its
/// period.
#[test]
fn the_return_from_a_long_hole_takes_10_ms() {
    for (codec, rate, per_ms) in CODECS {
        let pcm = voice(200.0, per_ms, 300, |_| 6_000.0);
        let part = |pcm: &[i16], ms: Range<usize>| {
            power(&pcm[(160 + ms.start) * per_ms..(160 + ms.end) * per_ms]).sqrt()
        };
        let whole = played(codec, rate, &pcm, 0..0);
        let back = played(codec, rate, &pcm, 5..8);
        let risen = [0..5, 5..10, 10..15].map(|ms| part(&back, ms.clone()) / part(&whole, ms));
        for (risen, wanted) in risen.into_iter().zip([0.27, 0.76, 1.0]) {
            assert!((risen - wanted).abs() < 0.12, "{}: {risen}, not {wanted}", codec.name());
        }
    }
}
