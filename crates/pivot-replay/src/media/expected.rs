//! What an authored case expects of its media (§12.2), judged: how much of
//! each stream its listener heard against what it may hear, each telephone
//! event whose digit it states, the numbering of what a leg hears, and what
//! reached a stranger. Each judges what a listener gets; none reads how the
//! system made it. Pure.

use std::collections::BTreeMap;
use std::time::Duration;

use pivot_schema::bundle::Failure;
use pivot_schema::media::Hears;
use pivot_schema::PivotV3;
use rtp_rules::{check, Formats, Kind, Options, Tolerance};
use rtp_trace::MediaTrace;
use scenario_harness::ListenerQuality;

use super::director::LegRun;
use super::figures::{Band, Figures, Peers, StreamFigures};

/// How far a timestamp may stand from the time before it is a leap: what a
/// receiver's buffer does not absorb.
const LEAP: Duration = Duration::from_secs(1);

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
    let strangers = runs.iter().flat_map(|run| {
        run.further.iter().filter(|socket| socket.stranger).map(move |socket| (run, socket))
    });
    strangers
        .filter_map(|(run, socket)| {
            let taken =
                |r: &&rtp_trace::MediaRecord| r.to == socket.local && r.seen.rtp().is_some();
            let packets = trace.records().iter().filter(taken).count();
            let packets = u64::try_from(packets).unwrap_or(u64::MAX);
            let sent_ms = packets.saturating_mul(u64::from(run.plan.ptime_ms()));
            (Band::of(sent_ms, quality) != Band::Normal).then(|| Failure::MediaDiverted {
                leg: run.plan.leg.clone(),
                socket: socket.name.clone(),
                packets,
            })
        })
        .collect()
}

/// A failure for each field in which what the system sent a leg of `runs`
/// that states clean numbering leapt under one SSRC: the media rules'
/// timestamp and sequence rules, at the tolerance of a leap.
pub(super) fn leapt(trace: &MediaTrace, runs: &[LegRun], formats: &Formats) -> Vec<Failure> {
    if !runs.iter().any(|run| run.plan.clean_numbering) {
        return Vec::new();
    }
    let interval_ms = u64::try_from(LEAP.as_millis()).unwrap_or(u64::MAX);
    let tolerance = Tolerance { interval_ms, ..Tolerance::CAPTURE };
    let options = Options { tolerance, formats: formats.clone(), ..Options::screen_capture() };
    let report = check(trace, options);
    let mut leaps: BTreeMap<(String, &str), (u64, String)> = BTreeMap::new();
    for finding in report.findings() {
        let field = match finding.kind {
            Kind::TimestampStep => "timestamp",
            Kind::SequenceJump => "sequence",
            _ => continue,
        };
        let hears = |run: &&LegRun| run.hears_at(None).iter().any(|(_, at)| *at == finding.to);
        let Some(run) = runs.iter().filter(|run| run.plan.clean_numbering).find(hears) else {
            continue;
        };
        let leap =
            leaps.entry((run.plan.leg.clone(), field)).or_insert_with(|| (0, finding.fact.clone()));
        leap.0 = leap.0.saturating_add(finding.count);
    }
    let failure = |((leg, field), (count, first)): ((String, &str), (u64, String))| {
        Failure::MediaLeapt { leg, field: field.to_string(), count, first }
    };
    leaps.into_iter().map(failure).collect()
}

/// A failure for each telephone event whose digit `document` states and the
/// stream's listener did not hear: the events sent toward a leg and those
/// it heard are paired in order, whatever their source.
pub(super) fn digits_lost(
    figures: &Figures,
    runs: &[LegRun],
    peers: &Peers,
    document: &PivotV3,
) -> Vec<Failure> {
    let streams = document.media.as_ref().map(|m| m.streams.as_slice()).unwrap_or_default();
    let mut ranks: BTreeMap<&str, usize> = BTreeMap::new();
    let mut lost = Vec::new();
    for s in figures.streams.iter().filter(|s| s.expected == Hears::All) {
        let only_peer = || peers.get(&s.from_leg).and_then(|legs| legs.first().cloned());
        let Some(to) = s.to_leg.clone().or_else(only_peer) else { continue };
        let Some(listener) = runs.iter().find(|run| run.plan.leg == to) else { continue };
        let heard = listener.events_heard();
        let stated = streams.get(s.stream).map(|m| m.telephone_events.as_slice());
        let rank = ranks.entry(listener.plan.leg.as_str()).or_default();
        for event in 0..s.events.len() {
            let heard_as = heard.get(*rank).map(|e| e.event);
            *rank = rank.saturating_add(1);
            let digit = stated.and_then(|events| events.get(event)).and_then(|e| e.digit);
            let Some(digit) = digit.filter(|digit| heard_as != Some(*digit)) else { continue };
            lost.push(Failure::MediaEventLost {
                stream: s.stream,
                from_leg: s.from_leg.clone(),
                event,
                digit,
                heard: heard_as,
            });
        }
    }
    lost
}

#[cfg(test)]
#[path = "expected_tests.rs"]
mod tests;
