//! What an authored case expects of its media (§12.2), judged: how much of
//! each stream its listener heard against what it may hear, the streams that
//! never played, and what reached a stranger; its digits are in `digits`, the
//! numbering of what a leg hears in `leaps`. Each judges what a listener
//! gets; none reads how the system made it. Pure.

use pivot_schema::bundle::Failure;
use pivot_schema::media::Hears;
use pivot_schema::PivotV3;
use rtp_trace::MediaTrace;
use scenario_harness::ListenerQuality;

use super::director::LegRun;
use super::figures::{Band, Figures, Peers, StreamFigures};
use super::plan::Played;

/// The bands of `s` where not all of it is to be heard: what its listener
/// missed is no shortfall.
pub(super) fn banded(s: StreamFigures) -> StreamFigures {
    match s.expected {
        Hears::All => s,
        Hears::Nothing | Hears::Any => StreamFigures { cut: Band::Normal, lost: Band::Normal, ..s },
    }
}

/// How long its listener heard `s`, in ms.
pub(super) fn heard_ms(s: &StreamFigures) -> u64 {
    s.heard.saturating_mul(u64::from(s.ptime_ms))
}

/// The failure of a stream no one may hear, heard past `quality`'s failing
/// threshold.
pub(super) fn heard_against(s: &StreamFigures, quality: ListenerQuality) -> Option<Failure> {
    let heard_ms = heard_ms(s);
    let failing = s.expected == Hears::Nothing
        && s.unverified.is_none()
        && Band::of(heard_ms, quality) == Band::Failing;
    let to_leg = s.to_leg.clone().filter(|_| failing)?;
    Some(Failure::MediaHeard {
        stream: s.stream,
        from_leg: s.from_leg.clone(),
        to_leg,
        heard_ms,
        fails_past_ms: u64::try_from(quality.fails_past.as_millis()).unwrap_or(u64::MAX),
    })
}

/// A failure for each stranger of `runs` the system sent more audio than
/// `quality` takes as normal: the other party's, at a party's packet time.
pub(super) fn diverted(
    trace: &MediaTrace,
    runs: &[LegRun],
    quality: ListenerQuality,
) -> Vec<Failure> {
    let sent = |run: &LegRun| {
        let ptime_ms = u64::from(run.plan.ptime_ms());
        let failing =
            move |packets: u64| Band::of(packets.saturating_mul(ptime_ms), quality) != Band::Normal;
        let strangers = run.sent_strangers(trace).into_iter();
        strangers
            .filter(|(_, packets)| failing(*packets))
            .map(|(socket, packets)| Failure::MediaDiverted {
                leg: run.plan.leg.clone(),
                socket,
                packets,
            })
            .collect::<Vec<_>>()
    };
    runs.iter().flat_map(sent).collect()
}

/// A failure for each stream an authored case states is to be heard that its
/// leg's endpoint never played, whatever the reason, where it would have
/// lasted past `quality`'s failing threshold.
pub(super) fn unplayed(
    figures: &Figures,
    runs: &[LegRun],
    peers: &Peers,
    document: &PivotV3,
    quality: ListenerQuality,
) -> Vec<Failure> {
    let streams = document.media.as_ref().map(|m| m.streams.as_slice()).unwrap_or_default();
    let listened = |leg: &str| peers.get(leg).is_some_and(|legs| !legs.is_empty());
    let legs = figures.legs.iter().filter(|leg| listened(&leg.leg));
    let unplayed = legs.flat_map(|leg| leg.unplayed.iter().map(move |(index, _)| (leg, *index)));
    unplayed
        .filter_map(|(leg, index)| {
            let stream = streams.get(index)?;
            let expect = stream.play.as_ref()?.expect.as_ref();
            let played = runs.iter().flat_map(|run| &run.plan.plays).find(|p| p.index == index);
            let lost_ms = played.map_or(stream.span_us / 1000, Played::lasts_ms);
            let owed = expect.is_none_or(|expect| expect.heard == Hears::All);
            (owed && Band::of(lost_ms, quality) == Band::Failing).then(|| Failure::MediaLost {
                stream: index,
                from_leg: leg.leg.clone(),
                to_leg: None,
                at_start: true,
                lost_ms,
                fails_past_ms: u64::try_from(quality.fails_past.as_millis()).unwrap_or(u64::MAX),
            })
        })
        .collect()
}

/// A failure for each run of talks an authored case states one after another
/// on a leg, its listener having missed more than half of each, that together
/// are missed past `quality`'s failing threshold where none is alone.
pub(super) fn silent(
    figures: &Figures,
    runs: &[LegRun],
    peers: &Peers,
    document: &PivotV3,
    quality: ListenerQuality,
) -> Vec<Failure> {
    let listened = |run: &&LegRun| peers.get(&run.plan.leg).is_some_and(|legs| !legs.is_empty());
    let mut failures = Vec::new();
    for run in runs.iter().filter(listened) {
        let talks = talks(figures, run, document);
        for gone in talks.split(|talk| talk.missed_ms.saturating_mul(2) <= talk.lasts_ms) {
            let missed_ms = gone.iter().map(|talk| talk.missed_ms).fold(0, u64::saturating_add);
            let alone = gone.len() < 2 || gone.iter().any(|talk| talk.fails(quality));
            if !alone && Band::of(missed_ms, quality) == Band::Failing {
                failures.push(Failure::MediaSilent {
                    from_leg: run.plan.leg.clone(),
                    streams: gone.iter().map(|talk| talk.stream).collect(),
                    missed_ms,
                    fails_past_ms: u64::try_from(quality.fails_past.as_millis())
                        .unwrap_or(u64::MAX),
                });
            }
        }
    }
    failures
}

/// A talk to be heard: how long it lasts, and how much of it its listener
/// missed, at its start and beyond.
struct Talk {
    stream: usize,
    lasts_ms: u64,
    missed_ms: u64,
    worst_ms: u64,
}

impl Talk {
    /// Whether it fails on its own.
    fn fails(&self, quality: ListenerQuality) -> bool {
        Band::of(self.worst_ms, quality) == Band::Failing
    }
}

/// The talks `document` states `run`'s party says and is to be heard, in
/// order; one its model could not verify is left out.
fn talks(figures: &Figures, run: &LegRun, document: &PivotV3) -> Vec<Talk> {
    let streams = document.media.as_ref().map(|m| m.streams.as_slice()).unwrap_or_default();
    let leg = figures.legs.iter().find(|leg| leg.leg == run.plan.leg);
    let owed = streams.iter().enumerate().filter(|(_, stream)| {
        let play = stream.play.as_ref().filter(|_| stream.leg == run.plan.leg);
        play.is_some_and(|p| p.expect.as_ref().is_none_or(|expect| expect.heard == Hears::All))
    });
    owed.filter_map(|(index, stream)| {
        let played = run.plan.plays.iter().find(|p| p.index == index);
        let lasts_ms = played.map_or(stream.span_us / 1000, Played::lasts_ms);
        let talk = |start_ms: u64, after_ms: u64| Talk {
            stream: index,
            lasts_ms,
            missed_ms: start_ms.saturating_add(after_ms),
            worst_ms: start_ms.max(after_ms),
        };
        match figures.streams.iter().find(|s| s.stream == index) {
            Some(s) => s.unverified.is_none().then(|| talk(s.start_ms(), s.missed_ms())),
            None => {
                let unplayed = leg?.unplayed.iter().any(|(unplayed, _)| *unplayed == index);
                unplayed.then(|| talk(lasts_ms, 0))
            }
        }
    })
    .collect()
}

#[cfg(test)]
#[path = "expected_tests.rs"]
mod tests;
