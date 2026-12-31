//! The audio model's judgement of a shape-mode cell, over the packet
//! model's figures: each stream an endpoint played in G.711 is judged by
//! the audio its listener played out, never by its packets' numbering, so a
//! system that re-originates or transcodes RTP is followed.
//!
//! - The audio sent is rebuilt from the stream's script
//!   ([`super::sent_audio`]); what each peer leg heard is its tape played
//!   out through a buffer of the lane's depth, decoding the payload type its
//!   own endpoint plays on its leg, the one its leg negotiated, else the
//!   stream's ([`super::listening`]). Both stand on the trace's clock.
//! - The comparison ([`media_harness::audio::heard_frames`]) tells, frame by
//!   frame, whether its copy plays; a copy that plays before its frame was
//!   sent is never heard. The listener is the peer leg whose audio holds the
//!   most frames of it.
//! - The figures are the packet model's, counted over the stream's audio
//!   frames sent up to the listener's dialog end (telephone events left
//!   out) by [`missed`]: the cut, the loss, the longest run, their bands; the
//!   first and last heard instants are the instants its listener played
//!   those frames.
//! - A stream whose audio sent or heard is not whole is not judged: its
//!   `unverified` says why, and it fails nothing. So is a stream of opaque
//!   frames, which carry no audio.
//! - Telephone events are paired in order on the leg: the n-th event sent
//!   toward a leg is heard where its listener reported an n-th, and each
//!   event it reported takes the first digit sent toward it with its code.
//!
//! The comparison's known limits are its own and the receiver's
//! (`media_harness::audio::compare`, `rtp_player_core` `playout`). Pure.

use std::collections::BTreeMap;
use std::time::Duration;

use media_harness::audio::{heard_frames, HeardAudio, SentFrame};
use media_harness::player::Codec;
use pivot_schema::PivotV3;
use rtp_trace::{MediaRecord, MediaTrace};
use scenario_harness::ListenerQuality;

use super::director::LegRun;
use super::events;
use super::figures::{
    missed, silences, unheard_until, Band, Figures, Missed, Peers, StreamFigures,
};
use super::fold::Start;
use super::listening::{listening, Listening};
use super::sent_audio::{sent_audio, Sent};
use super::tape;

/// What the audio model reads of a cell: its trace, what each leg's
/// endpoint did, its document, and the playout depth.
#[derive(Clone, Copy)]
pub(crate) struct Heard<'a> {
    pub(crate) trace: &'a MediaTrace,
    pub(crate) runs: &'a [LegRun],
    pub(crate) document: &'a PivotV3,
    pub(crate) depth: Duration,
}

/// Each leg's playout, of one socket where a stream names it, by the
/// payload type it decodes, made once.
type Listenings = BTreeMap<(String, Option<String>, u8), Result<Listening, String>>;

/// `figures`, the packet model's, with each stream played in G.711 judged
/// by its audio among its leg's `peers`, banded under `quality`, and the
/// telephone events paired in order on each leg.
pub(crate) fn judged(
    mut figures: Figures,
    heard: Heard<'_>,
    peers: &Peers,
    quality: ListenerQuality,
) -> Figures {
    let mut listenings = Listenings::new();
    let taped: Vec<(usize, Vec<&MediaRecord>)> = tape::taped(&figures, heard.trace, heard.runs)
        .into_iter()
        .map(|taped| (taped.at, taped.sent))
        .collect();
    for (at, sent) in taped {
        let Some(stream) = figures.streams.get_mut(at) else { continue };
        *stream = judged_stream(stream.clone(), &sent, heard, peers, quality, &mut listenings);
    }
    for stream in figures.streams.iter_mut().filter(|s| s.played && s.opaque) {
        let why = "its packets carry opaque frames, no audio to compare";
        *stream = unverified(stream.clone(), why.into());
    }
    paired_in_order(&mut figures, heard.runs);
    figures
}

/// What `run`'s leg decodes of a stream sent in `codec`: the payload type
/// its own endpoint plays, else `codec`'s.
fn decoded_by(run: &LegRun, codec: Codec) -> u8 {
    run.plan.plays.first().map_or(codec, |played| played.codec).payload_number()
}

/// The instant stream `index` of `run` fell due, where it played.
fn due_of(run: &LegRun, index: usize) -> Option<u64> {
    run.starts.iter().find_map(|start| match *start {
        Start::Played { index: played, due_ms, .. } if played == index => Some(due_ms),
        Start::Played { .. }
        | Start::Unplayed { .. }
        | Start::Waited { .. }
        | Start::Ended { .. } => None,
    })
}

/// `s` not judged, for `why`: it states what was sent and counted, and no
/// listener, nothing heard, missed or lost.
fn unverified(s: StreamFigures, why: String) -> StreamFigures {
    StreamFigures {
        unverified: Some(why),
        to_leg: None,
        heard: 0,
        cut_ms: 0,
        cut: Band::Normal,
        unheard: false,
        lost_ms: 0,
        lost: Band::Normal,
        longest_lost_ms: 0,
        first_heard_ms: None,
        last_heard_ms: None,
        silences: Vec::new(),
        ..s
    }
}

/// `s` judged by its audio: `sent` its records in send order.
fn judged_stream(
    s: StreamFigures,
    sent: &[&MediaRecord],
    heard: Heard<'_>,
    peers: &Peers,
    quality: ListenerQuality,
    listenings: &mut Listenings,
) -> StreamFigures {
    let Some(run) = heard.runs.iter().find(|run| run.plan.leg == s.from_leg) else {
        return unverified(s, "its leg has no endpoint".into());
    };
    let Some(due_ms) = due_of(run, s.stream) else {
        return unverified(s, "it never played".into());
    };
    let frames = match sent_audio(sent, run, s.stream, heard.document) {
        Ok(frames) => frames,
        Err(why) => return unverified(s, why),
    };
    let may_hear = peers.get(&run.plan.leg);
    let candidates: Vec<&LegRun> = heard
        .runs
        .iter()
        .filter(|other| may_hear.is_some_and(|peers| peers.contains(&other.plan.leg)))
        .collect();
    let mut best: Option<(usize, &LegRun, Vec<Option<Duration>>)> = None;
    for other in &candidates {
        let payload_type = decoded_by(other, run.plan.codec());
        let on = s.on_socket.as_deref();
        let key = (other.plan.leg.clone(), s.on_socket.clone(), payload_type);
        let played = listenings
            .entry(key)
            .or_insert_with(|| listening(other, on, payload_type, heard.depth, heard.trace));
        let played = match played {
            Ok(played) => played,
            Err(why) => return unverified(s, why.clone()),
        };
        let at = heard_in(&frames, played);
        let count = at.iter().flatten().count();
        if count > 0 && best.as_ref().is_none_or(|(most, _, _)| count > *most) {
            best = Some((count, other, at));
        }
    }
    let listener = best.as_ref().map(|(_, listener, _)| *listener);
    let until_ms = listener.map_or_else(|| unheard_until(run, &candidates), |l| l.ended_ms);
    let heard_at = best.map(|(_, _, at)| at).unwrap_or_default();
    let counted: Vec<(u64, Option<Duration>)> = frames
        .iter()
        .enumerate()
        .filter(|(_, (at_ms, _))| *at_ms <= until_ms)
        .map(|(n, (at_ms, _))| (*at_ms, heard_at.get(n).copied().flatten()))
        .collect();
    let Missed { cut, heard: heard_count, lost, longest_lost } =
        missed(&counted, s.ptime_ms, Option::is_some);
    let ms = |frames: usize| count_of(frames).saturating_mul(u64::from(s.ptime_ms));
    let played_ms: Vec<u64> = counted.iter().filter_map(|(_, at)| at.map(ms_of)).collect();
    let cut_ms = ms(cut);
    let start_ms = s.waited_ms.saturating_add(cut_ms);
    let unheard = s.listened && heard_count == 0 && start_ms.saturating_add(s.shut_ms) > 0;
    let cut_band = Band::of(start_ms, quality);
    let lost_ms = ms(lost);
    StreamFigures {
        to_leg: listener.map(|l| l.plan.leg.clone()),
        counted: count_of(counted.len()),
        heard: count_of(heard_count),
        cut_ms,
        cut: if unheard { cut_band.max(Band::Degraded) } else { cut_band },
        unheard,
        lost_ms,
        lost: Band::of(lost_ms.saturating_add(s.shut_ms), quality),
        longest_lost_ms: ms(longest_lost),
        first_heard_ms: played_ms.iter().min().map(|at| at.saturating_sub(due_ms)),
        last_heard_ms: played_ms.iter().max().map(|at| at.saturating_sub(due_ms)),
        silences: silences(
            played_ms.iter().map(|at| at.saturating_sub(due_ms)),
            s.ptime_ms,
            quality,
        ),
        ..s
    }
}

/// The instant each of `frames` starts playing in `played`, by the
/// comparison, on the trace's clock; `None` where it does not. Both are
/// moved to start at the earlier of the two first, so that the
/// comparison's ticks stay small whatever instant the trace's clock reads.
fn heard_in(frames: &[Sent], played: &Listening) -> Vec<Option<Duration>> {
    let first = frames.iter().map(|(_, frame)| frame.at).chain([played.from]).min();
    let origin = first.unwrap_or_default();
    let sent: Vec<SentFrame> = frames
        .iter()
        .map(|(_, frame)| SentFrame {
            at: frame.at.saturating_sub(origin),
            samples: frame.samples.clone(),
        })
        .collect();
    let heard = HeardAudio { from: played.from.saturating_sub(origin), samples: &played.samples };
    heard_frames(&sent, heard)
        .into_iter()
        .map(|at| at.map(|at| origin.saturating_add(at)))
        .collect()
}

/// Each stream's telephone events heard by rank among those sent toward
/// its listener, and each leg's reported events against the digits sent
/// toward it, in order.
fn paired_in_order(figures: &mut Figures, runs: &[LegRun]) {
    let reported = |leg: &str| runs.iter().find(|run| run.plan.leg == leg);
    let mut ranks: BTreeMap<String, usize> = BTreeMap::new();
    let mut toward: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for stream in &mut figures.streams {
        let Some(to) = stream.to_leg.clone() else { continue };
        let heard = reported(&to).map_or(0, |run| run.events_heard(None).len());
        let rank = ranks.entry(to.clone()).or_default();
        for event in &mut stream.events {
            event.heard_packets = if *rank < heard { event.packets } else { 0 };
            *rank = rank.saturating_add(1);
        }
        toward.entry(to).or_default().extend(stream.events.iter().filter_map(|e| e.digit));
    }
    for leg in &mut figures.legs {
        let Some(run) = reported(&leg.leg) else { continue };
        let sent = toward.get(&leg.leg).map(Vec::as_slice).unwrap_or_default();
        leg.heard_events = events::heard_in_order(&run.events_heard(None), sent);
    }
}

/// What the listener of `stream` played of it, as the audio model keeps
/// it off a cell's trace and runs at a playout depth: `span` samples from
/// the instant its first frame plays by the alignment of the first frame
/// heard, and that instant in ms after its due instant; silence from its
/// first packet sent where none was heard. `None` where the playout is not
/// whole.
pub(crate) fn kept(
    stream: &StreamFigures,
    (trace, runs, depth): (&MediaTrace, &[LegRun], Duration),
    span: u64,
) -> Option<(u64, Vec<i16>)> {
    let run = runs.iter().find(|run| run.plan.leg == stream.from_leg)?;
    let due_ms = due_of(run, stream.stream)?;
    let len = usize::try_from(span).ok()?;
    let listener =
        stream.to_leg.as_deref().and_then(|to| runs.iter().find(|run| run.plan.leg == to));
    let (Some(listener), Some(first_heard_ms)) = (listener, stream.first_heard_ms) else {
        return Some((stream.first_sent_ms.unwrap_or(0), vec![0; len]));
    };
    let payload_type = decoded_by(listener, run.plan.codec());
    let played =
        listening(listener, stream.on_socket.as_deref(), payload_type, depth, trace).ok()?;
    let starts_after_due_ms = first_heard_ms.saturating_sub(stream.cut_ms);
    let start = Duration::from_millis(due_ms.saturating_add(starts_after_due_ms));
    Some((starts_after_due_ms, window(&played, start, len)))
}

/// `len` samples of `played` from the instant `start`, silence where it
/// holds none.
fn window(played: &Listening, start: Duration, len: usize) -> Vec<i16> {
    let tick = |at: Duration| i128::try_from(at.as_micros() * 8 / 1000).unwrap_or(i128::MAX);
    let skip = tick(start).saturating_sub(tick(played.from));
    (0..len)
        .map(|n| {
            let at = skip.saturating_add(i128::try_from(n).unwrap_or(i128::MAX));
            usize::try_from(at).ok().and_then(|at| played.samples.get(at)).copied().unwrap_or(0)
        })
        .collect()
}

fn ms_of(at: Duration) -> u64 {
    u64::try_from(at.as_millis()).unwrap_or(u64::MAX)
}

fn count_of(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "audio_tests.rs"]
mod tests;
