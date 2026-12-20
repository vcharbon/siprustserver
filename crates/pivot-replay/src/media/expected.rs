//! What an authored case expects of its media (§12.2), judged: how much of
//! each stream its listener heard against what it may hear, the streams that
//! never played, and what reached a stranger; its digits are in `digits`, the
//! numbering of what a leg hears in `leaps`. Each judges what a listener
//! gets; none reads how the system made it. Pure.

use std::collections::BTreeMap;

use pivot_schema::bundle::Failure;
use pivot_schema::media::Hears;
use pivot_schema::PivotV3;
use rtp_trace::MediaTrace;
use scenario_harness::ListenerQuality;

use super::director::LegRun;
use super::figures::{Band, Figures, LegFigures, Peers, StreamFigures};
use super::fold::Start;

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
            let lost_ms = runs.iter().find_map(|run| run.plan.lasts_ms(index))?;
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
/// in one line of a leg ([`lines`]), its listener having missed more than
/// half of what each was to say, that together are missed past `quality`'s
/// failing threshold where none is alone.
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
        let lines = lines(figures, run, document);
        let heard = |talk: &Talk| talk.missed_ms.saturating_mul(2) <= talk.owed_ms;
        for gone in lines.iter().flat_map(|talks| talks.split(heard)) {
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

/// A talk to be heard: the instant it fell due, what it was to say as it
/// played, and how much of that its listener missed, at its start and
/// beyond.
struct Talk {
    stream: usize,
    at_ms: u64,
    owed_ms: u64,
    missed_ms: u64,
    worst_ms: u64,
    /// Whether it was played, or waited to be.
    played: bool,
}

impl Talk {
    /// Whether it fails on its own.
    fn fails(&self, quality: ListenerQuality) -> bool {
        Band::of(self.worst_ms, quality) == Band::Failing
    }
}

/// The talks `document` states `run`'s party says and is to be heard, each
/// line of them in the order they fell due, one that never did where the one
/// before it ends: those that replace one another are a line, and so are
/// those each socket says beside them. One never played was to last until
/// the next of its line at most. Left out: one its model could not verify,
/// and one that had nothing to say.
fn lines(figures: &Figures, run: &LegRun, document: &PivotV3) -> Vec<Vec<Talk>> {
    let streams = document.media.as_ref().map(|m| m.streams.as_slice()).unwrap_or_default();
    let leg = figures.legs.iter().find(|leg| leg.leg == run.plan.leg);
    let mut lines: BTreeMap<Option<Option<&str>>, Vec<Talk>> = BTreeMap::new();
    for (stream, stated) in streams.iter().enumerate().filter(|(_, s)| s.leg == run.plan.leg) {
        let Some(play) = &stated.play else { continue };
        if play.expect.as_ref().is_some_and(|expect| expect.heard != Hears::All) {
            continue;
        }
        let came_out = figures.streams.iter().find(|s| s.stream == stream);
        let (owed_ms, start_ms, after_ms) = match came_out {
            Some(s) if s.unverified.is_none() => (s.owed_ms(), s.start_ms(), s.missed_ms()),
            Some(_) => continue,
            None => {
                let unplayed = |leg: &LegFigures| leg.unplayed.iter().any(|u| u.0 == stream);
                if !leg.is_some_and(unplayed) {
                    continue;
                }
                let Some(lasts_ms) = run.plan.lasts_ms(stream) else { continue };
                (lasts_ms, lasts_ms, 0)
            }
        };
        if owed_ms == 0 {
            continue;
        }
        let due_ms = run.starts.iter().find(|s| s.index() == stream).and_then(Start::due_ms);
        let talks = lines.entry(play.beside.then_some(play.socket.as_deref())).or_default();
        let after = || talks.last().map_or(0, |t| t.at_ms.saturating_add(t.missed_ms));
        let at_ms = due_ms.unwrap_or_else(after);
        talks.push(Talk {
            stream,
            at_ms,
            owed_ms,
            missed_ms: start_ms.saturating_add(after_ms),
            worst_ms: start_ms.max(after_ms),
            played: came_out.is_some(),
        });
    }
    let mut lines: Vec<Vec<Talk>> = lines.into_values().collect();
    for talks in &mut lines {
        talks.sort_by_key(|talk| talk.at_ms);
        let mut next_ms = u64::MAX;
        for talk in talks.iter_mut().rev() {
            if !talk.played {
                let until_next_ms = next_ms.saturating_sub(talk.at_ms);
                talk.owed_ms = talk.owed_ms.min(until_next_ms);
                talk.missed_ms = talk.missed_ms.min(until_next_ms);
            }
            next_ms = talk.at_ms;
        }
        talks.retain(|talk| talk.owed_ms > 0);
    }
    lines
}

#[cfg(test)]
#[path = "expected_tests.rs"]
mod tests;
