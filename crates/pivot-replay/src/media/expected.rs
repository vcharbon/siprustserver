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

#[cfg(test)]
#[path = "expected_tests.rs"]
mod tests;
