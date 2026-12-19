//! Whether one frame of a voice clip can be told from the audio around it:
//! each clip looped as a player sends it, cut in frames of its packet time,
//! passed through G.711, and every frame's likeness to its true copy set
//! against its likeness to the frame one before and one after, to the samples
//! at any other lag within one frame, and, at 20 ms, within one second, the
//! clip's loop (2 s) aside. The likeness is the cosine of the two frames'
//! samples, and its residual in dB the energy it leaves unexplained. Each
//! figure is printed; a true copy stands `MARGIN_DB` above the comparison's
//! floor, [`HEARD_RESIDUAL_DB`], and every other alignment `MARGIN_DB` below
//! it.

use media_harness::audio::HEARD_RESIDUAL_DB;
use media_harness::player::Codec;
use media_harness::{reference_clip, ClipName, CLIP_SAMPLE_RATE};

const MARGIN_DB: f64 = 5.0;

const SAMPLES_PER_MS: usize = CLIP_SAMPLE_RATE as usize / 1000;

const LOOP_SAMPLES: usize = 2 * CLIP_SAMPLE_RATE as usize;

const WINDOW_SAMPLES: usize = CLIP_SAMPLE_RATE as usize;

const SHORT_MS: usize = 600;

const LONG_MS: usize = 4000;

const WINDOW_PTIME_MS: usize = 20;

fn said(clip: ClipName, ms: usize) -> Vec<i16> {
    reference_clip(clip).into_iter().cycle().take(ms * SAMPLES_PER_MS).collect()
}

fn through(codec: Codec, samples: &[i16]) -> Vec<i16> {
    let mut out = Vec::with_capacity(samples.len());
    codec.decode_into(&codec.encode(samples), &mut out);
    out
}

fn residual_db(cosine: f64) -> f64 {
    -10.0 * (1.0 - cosine * cosine).max(1e-12).log10()
}

struct Signal<'a> {
    samples: &'a [i16],
    energy: Vec<i64>,
}

impl<'a> Signal<'a> {
    fn new(samples: &'a [i16]) -> Self {
        let mut energy = Vec::with_capacity(samples.len() + 1);
        energy.push(0i64);
        for s in samples {
            let last = energy[energy.len() - 1];
            energy.push(last + i64::from(*s) * i64::from(*s));
        }
        Self { samples, energy }
    }

    fn norm(&self, start: usize, len: usize) -> f64 {
        ((self.energy[start + len] - self.energy[start]) as f64).sqrt()
    }

    fn cosine(&self, a: usize, other: &Signal<'_>, b: usize, len: usize) -> f64 {
        let (x, y) = (&self.samples[a..a + len], &other.samples[b..b + len]);
        let mut dot = 0i64;
        for i in 0..len {
            dot += i64::from(x[i]) * i64::from(y[i]);
        }
        let scale = self.norm(a, len) * other.norm(b, len);
        if scale == 0.0 {
            0.0
        } else {
            dot as f64 / scale
        }
    }

    fn len(&self) -> usize {
        self.samples.len()
    }
}

fn best_other(sent: &Signal<'_>, at: usize, len: usize, lags: usize) -> f64 {
    let mut best = f64::MIN;
    for lag in 1..=lags {
        if lag % LOOP_SAMPLES == 0 {
            continue;
        }
        if at + lag + len <= sent.len() {
            best = best.max(sent.cosine(at, sent, at + lag, len));
        }
        if let Some(earlier) = at.checked_sub(lag) {
            best = best.max(sent.cosine(at, sent, earlier, len));
        }
    }
    best
}

struct Measure {
    truth: [f64; 3],
    neighbour: f64,
    within_frame: f64,
    within_window: Option<f64>,
    looped: Option<f64>,
}

impl Measure {
    fn worst_other(&self) -> f64 {
        self.neighbour.max(self.within_frame).max(self.within_window.unwrap_or(f64::MIN))
    }

    fn worst_truth(&self) -> f64 {
        self.truth.into_iter().fold(f64::MAX, f64::min)
    }
}

fn measure(clip: ClipName, ms: usize, ptime_ms: usize) -> Measure {
    let len = ptime_ms * SAMPLES_PER_MS;
    let sent_samples = through(Codec::Pcmu, &said(clip, ms));
    let to_pcma = through(Codec::Pcma, &sent_samples);
    let back = through(Codec::Pcmu, &to_pcma);
    let sent = Signal::new(&sent_samples);
    let paths = [Signal::new(&sent_samples), Signal::new(&to_pcma), Signal::new(&back)];
    let frames = sent.len() / len;
    let windowed = |frame: usize| {
        ptime_ms == WINDOW_PTIME_MS
            && (ms == SHORT_MS || (frame * len).abs_diff(LOOP_SAMPLES) < LOOP_SAMPLES / 2)
    };
    let mut m = Measure {
        truth: [f64::MAX; 3],
        neighbour: f64::MIN,
        within_frame: f64::MIN,
        within_window: None,
        looped: None,
    };
    for frame in 0..frames {
        let at = frame * len;
        for (truth, heard) in m.truth.iter_mut().zip(&paths) {
            *truth = truth.min(sent.cosine(at, heard, at, len));
        }
        for other in
            [frame.checked_sub(1), Some(frame + 1).filter(|n| *n < frames)].into_iter().flatten()
        {
            m.neighbour = m.neighbour.max(sent.cosine(at, &sent, other * len, len));
        }
        m.within_frame = m.within_frame.max(best_other(&sent, at, len, len));
        if windowed(frame) {
            let best = best_other(&sent, at, len, WINDOW_SAMPLES);
            m.within_window = Some(m.within_window.map_or(best, |w| w.max(best)));
        }
        if at + LOOP_SAMPLES + len <= sent.len() {
            let looped = sent.cosine(at, &sent, at + LOOP_SAMPLES, len);
            m.looped = Some(m.looped.map_or(looped, |l| l.min(looped)));
        }
    }
    m
}

fn shown(cosine: f64) -> String {
    format!("{cosine:.4} ({:.1} dB)", residual_db(cosine))
}

fn told_apart(clip: ClipName) {
    let mut faults = Vec::new();
    for ptime_ms in [10, 20, 30] {
        for ms in [SHORT_MS, LONG_MS] {
            let m = measure(clip, ms, ptime_ms);
            let [pcmu, to_pcma, back] = m.truth.map(shown);
            eprintln!(
                "{clip} {ms} ms at {ptime_ms} ms: true copy min: pcmu {pcmu}, to pcma {to_pcma}, \
                 pcmu-pcma-pcmu {back}; one frame either way max {}; any lag within a frame max \
                 {}; any lag within 1 s, the loop aside, max {}; one loop later min {}",
                shown(m.neighbour),
                shown(m.within_frame),
                m.within_window.map_or_else(|| "-".to_string(), shown),
                m.looped.map_or_else(|| "-".to_string(), shown),
            );
            if residual_db(m.worst_truth()) < HEARD_RESIDUAL_DB + MARGIN_DB {
                faults.push(format!(
                    "{ms} ms at {ptime_ms} ms: a true copy at {}",
                    shown(m.worst_truth())
                ));
            }
            if residual_db(m.worst_other()) > HEARD_RESIDUAL_DB - MARGIN_DB {
                faults.push(format!(
                    "{ms} ms at {ptime_ms} ms: another alignment at {}",
                    shown(m.worst_other())
                ));
            }
            if m.looped.is_some_and(|looped| residual_db(looped) < HEARD_RESIDUAL_DB) {
                faults.push(format!("{ms} ms at {ptime_ms} ms: one loop later is no copy"));
            }
        }
    }
    assert!(faults.is_empty(), "{clip}: {faults:#?}");
}

#[test]
fn a_frame_of_alice_is_told_from_the_audio_around_it() {
    told_apart(ClipName::Alice);
}

#[test]
fn a_frame_of_bob_is_told_from_the_audio_around_it() {
    told_apart(ClipName::Bob);
}

#[test]
fn a_frame_of_charlie_is_told_from_the_audio_around_it() {
    told_apart(ClipName::Charlie);
}
