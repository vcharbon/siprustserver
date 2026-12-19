//! The comparison of the audio a listener heard with the audio a stream
//! sent, frame by frame: for each packet time of the sent stream, whether
//! its copy plays in the audio heard, and at which instant. Pure.
//!
//! The sent frames and the audio heard stand on one clock. A frame's copy
//! is sought from the instant it was sent to [`LATEST_HEARD`] after, and
//! never before the end of the copy found for the frame before it: the
//! alignment only moves forward, and stays under the clips' 2 s loop, whose
//! copies are identical: a stream that says the same samples twice within
//! that window can not be told apart, and its first copy is taken. It
//! follows a path that delays, renumbers, re-stamps on its own clock or
//! closes the gap a lost frame left: the place a frame is sought first is
//! where the alignment of the frame before puts it, then right after that
//! frame's copy, then the earliest place in its window.
//!
//! A place holds a frame's copy where their cosine leaves at most
//! [`HEARD_RESIDUAL_DB`] below the frame's energy unexplained. A frame with
//! no energy can not be told by likeness: it takes the verdict of the frame
//! with energy before it, or of the first one after it at the stream's start.
//!
//! Known limits: a copy past [`LATEST_HEARD`] is not heard; a lost frame
//! whose place the same samples fill, the clip one loop later, is heard; a
//! gain that clips, or a noise floor within [`HEARD_RESIDUAL_DB`] of a
//! frame's level, can leave a frame played unheard; A-law decodes digital
//! silence to its smallest steps, so a silent frame sent in A-law is told
//! by likeness, not by its neighbour's verdict: lost, it is unheard where
//! the same frame in mu-law is heard, and near-silence in its place is
//! heard.

use std::time::Duration;

use rtp_player_core::{Codec, Packet, CLOCK_RATE};
use rtp_wire::RtpPacket;

/// The residual, in dB below a frame's energy, a copy leaves at most. On
/// the reference voices, a copy through one G.711 transcoding leaves 29.8 dB
/// or more at 10 ms and 35.3 dB or more at 20 and 30 ms; any other alignment
/// leaves 17.4 dB or less within a frame at 10 to 30 ms, and 16.6 dB or less
/// within one second at 20 ms, the one packet time measured that wide
/// (`tests/it/frame_location.rs`); provisional.
pub const HEARD_RESIDUAL_DB: f64 = 24.0;

/// How long after a frame was sent its copy is sought at most: below the
/// reference clips' 2 s loop.
pub const LATEST_HEARD: Duration = Duration::from_secs(1);

/// One packet time of a sent stream: the instant its packet left and its
/// samples, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentFrame {
    pub at: Duration,
    pub samples: Vec<i16>,
}

/// The audio a listener heard: 8 kHz samples from the instant `from`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeardAudio<'a> {
    pub from: Duration,
    pub samples: &'a [i16],
}

/// The frames of the audio packets of `codec` among `packets`, each at the
/// instant its packet is due; every other packet left out.
pub fn sent_frames(packets: &[Packet], codec: Codec) -> Vec<SentFrame> {
    packets
        .iter()
        .filter_map(|packet| {
            let rtp = RtpPacket::parse(&packet.bytes).ok()?;
            (rtp.payload_type().get() == codec.payload_number()).then(|| {
                let mut samples = Vec::with_capacity(rtp.payload().len());
                codec.decode_into(rtp.payload(), &mut samples);
                SentFrame { at: packet.at, samples }
            })
        })
        .collect()
}

/// For each of `sent`, the instant its copy starts in `heard`; `None`
/// where none plays.
pub fn heard_frames(sent: &[SentFrame], heard: HeardAudio<'_>) -> Vec<Option<Duration>> {
    let signal = Signal::new(heard.samples);
    let floor = heard_floor();
    let latest = tick_of(LATEST_HEARD);
    let from = tick_of(heard.from);
    let mut found: Vec<Verdict> = Vec::with_capacity(sent.len());
    let mut last: Option<Found> = None;
    for frame in sent {
        let at = tick_of(frame.at) - from;
        let frame_energy = energy(&frame.samples);
        if frame_energy == 0.0 {
            found.push(Verdict::Silent { at });
            continue;
        }
        let window =
            Window { at, earliest: last.map_or(at, |l| at.max(l.end)), latest: at + latest };
        let start = sought(&signal, (&frame.samples, frame_energy), window, last, floor);
        if let Some(start) = start {
            last = Some(Found { end: start + len_of(&frame.samples), offset: start - at });
        }
        found.push(Verdict::Judged { at, start });
    }
    settle(&found).into_iter().map(|start| start.map(|s| instant_of(from + s))).collect()
}

/// The cosine a copy reaches at least: the one that leaves
/// [`HEARD_RESIDUAL_DB`] unexplained.
fn heard_floor() -> f64 {
    (1.0 - 10f64.powf(-HEARD_RESIDUAL_DB / 10.0)).sqrt()
}

/// The copy found for the last frame judged: the heard sample after its
/// end, and its start less its frame's sent tick.
#[derive(Debug, Clone, Copy)]
struct Found {
    end: i64,
    offset: i64,
}

/// Where a frame sent at tick `at` of the heard audio's timeline may start.
#[derive(Debug, Clone, Copy)]
struct Window {
    at: i64,
    earliest: i64,
    latest: i64,
}

enum Verdict {
    Judged { at: i64, start: Option<i64> },
    Silent { at: i64 },
}

/// The start of the copy of `frame`, of its samples and their energy, in
/// `signal` within `window`: the alignment of the frame before, then right
/// after its copy, then the earliest place in the window.
fn sought(
    signal: &Signal<'_>,
    frame: (&[i16], f64),
    window: Window,
    last: Option<Found>,
    floor: f64,
) -> Option<i64> {
    let fits = |start: i64| {
        start >= window.earliest && start <= window.latest && signal.holds(start, frame.0.len())
    };
    let copy = |start: &i64| fits(*start) && signal.cosine(*start, frame) >= floor;
    let followed = last.into_iter().flat_map(|l| [window.at + l.offset, l.end]);
    followed.chain(window.earliest.max(0)..=window.latest).find(copy)
}

/// Each frame's start: a judged frame's own, a silent frame's where the
/// alignment of the judged frame before it puts it, or of the first one
/// after it at the stream's start.
fn settle(found: &[Verdict]) -> Vec<Option<i64>> {
    let first = found.iter().find_map(|v| match v {
        Verdict::Judged { at, start } => Some((*at, *start)),
        Verdict::Silent { .. } => None,
    });
    let mut before = first;
    found
        .iter()
        .map(|v| match v {
            Verdict::Judged { at, start } => {
                before = Some((*at, *start));
                *start
            }
            Verdict::Silent { at } => {
                before.and_then(|(b_at, b_start)| b_start.map(|s| s + at - b_at))
            }
        })
        .collect()
}

/// The audio heard with the running sum of its energy.
struct Signal<'a> {
    samples: &'a [i16],
    energy: Vec<f64>,
}

impl<'a> Signal<'a> {
    fn new(samples: &'a [i16]) -> Self {
        let mut energy = Vec::with_capacity(samples.len() + 1);
        let mut sum = 0.0;
        energy.push(sum);
        for s in samples {
            sum += f64::from(*s) * f64::from(*s);
            energy.push(sum);
        }
        Self { samples, energy }
    }

    fn holds(&self, start: i64, len: usize) -> bool {
        usize::try_from(start).is_ok_and(|s| s + len <= self.samples.len())
    }

    /// The cosine of `frame`, its samples and their energy, and the heard
    /// samples from `start`; 0 where either has no energy or the heard
    /// audio holds no frame there.
    fn cosine(&self, start: i64, (frame, frame_energy): (&[i16], f64)) -> f64 {
        let Ok(start) = usize::try_from(start) else { return 0.0 };
        let end = start + frame.len();
        let (Some(heard), Some(to), Some(at)) =
            (self.samples.get(start..end), self.energy.get(end), self.energy.get(start))
        else {
            return 0.0;
        };
        let scale = ((to - at) * frame_energy).sqrt();
        if scale == 0.0 {
            return 0.0;
        }
        let dot: f64 = heard.iter().zip(frame).map(|(h, f)| f64::from(*h) * f64::from(*f)).sum();
        dot / scale
    }
}

fn energy(samples: &[i16]) -> f64 {
    samples.iter().map(|s| f64::from(*s) * f64::from(*s)).sum()
}

fn len_of(samples: &[i16]) -> i64 {
    i64::try_from(samples.len()).unwrap_or(i64::MAX)
}

fn tick_of(at: Duration) -> i64 {
    i64::try_from(at.as_nanos() * u128::from(CLOCK_RATE) / 1_000_000_000).unwrap_or(i64::MAX)
}

fn instant_of(tick: i64) -> Duration {
    let ticks = u64::try_from(tick).unwrap_or(0);
    Duration::from_nanos(ticks.saturating_mul(1_000_000_000) / u64::from(CLOCK_RATE))
}
