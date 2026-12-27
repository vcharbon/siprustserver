//! What each change of a call cost the party that hears it: the audio owed that
//! party from the change to the next one, and how much of it was missed before
//! the first heard ([`callfuzz::heard::Change`]). What a party withheld, or its
//! own path lost, is owed no one. Pure.
//!
//! - A change of what a party says is measured by the figures of the talk it
//!   opens.
//! - A signalled one is measured by the packets each party sent from where it
//!   talks, from the instant its offerer was delivered the 2xx until the next
//!   one is asked for, that the parties' own descriptions agree to: heard where
//!   the other party's description in force says, or where the next one asks
//!   once it does.
//! - A digit is measured by the packets of voice its party sent from it to its
//!   next one, under the source it had: heard on any port of the other party's.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use callfuzz::heard::Change;
use callfuzz::Dim;
use pivot_replay::media::director::LegRun;
use pivot_replay::media::figures::{Figures, StreamFigures};
use pivot_replay::media::script::EVENT_PAYLOAD_TYPE;
use rtp_trace::MediaTrace;

use super::drawn::{Drawn, PTIME_MS};
use super::section::{CALLEE, CALLER};
use super::signalled::{Stated, Turn};

/// The legs of a call's parties.
const LEGS: [&str; 2] = [CALLER, CALLEE];

/// The changes of what the parties of `drawn` say, by the `figures` of their
/// streams, `talks` naming each talk's for each party; none of a talk that owed
/// nothing or could not be judged.
pub(super) fn said(drawn: &Drawn, figures: &Figures, talks: &[Vec<usize>; 2]) -> Vec<Change> {
    let mut changes = Vec::new();
    for (nth, (said, streams)) in drawn.parties.iter().zip(talks).enumerate() {
        for (talk, stream) in said.talks.iter().zip(streams) {
            let judged = figures.streams.iter().find(|figures| figures.stream == *stream);
            let judged = judged.filter(|figures| figures.unverified.is_none());
            let Some((opened, figures)) = talk.opened_by.zip(judged) else { continue };
            changes.extend(opens(opened.row().word, LEGS[1 - nth], figures, talk.from_ms));
        }
    }
    changes
}

fn opens(kind: &str, to: &str, figures: &StreamFigures, at_ms: u64) -> Option<Change> {
    let owed_ms = figures.owed_ms();
    let interrupted_ms = if figures.heard == 0 { owed_ms } else { figures.start_ms() };
    let change = Change {
        kind: kind.to_owned(),
        to: to.to_owned(),
        at_ms,
        owed_ms,
        interrupted_ms,
        missed_ms: interrupted_ms.max(figures.start_ms().saturating_add(figures.missed_ms())),
        never_heard: figures.heard == 0,
    };
    (owed_ms > 0).then_some(change)
}

/// A packet's numbering, which a relay that does not touch RTP keeps.
type Numbered = (u32, u16, u32);

/// What a party said, told from the packet before it: which source, and whether
/// a telephone event.
type Voice = (u32, bool);

/// The change each digit makes of what a party says, by the `trace` of a call
/// answered at `answered_ms`; `figures` name the ports of each party.
pub(super) fn dialled(figures: &Figures, trace: &MediaTrace, answered_ms: u64) -> Vec<Change> {
    let ports = LEGS.map(|role| {
        let leg = figures.legs.iter().find(|leg| leg.leg == role);
        let ports = leg.into_iter().flat_map(|leg| leg.further.iter().chain([&leg.local]));
        ports.copied().collect::<BTreeSet<SocketAddr>>()
    });
    let mut taken: [BTreeSet<Numbered>; 2] = Default::default();
    let mut sent: [Vec<(u64, Voice, Numbered)>; 2] = Default::default();
    for record in trace.records() {
        let Some(rtp) = record.seen.rtp() else { continue };
        let numbered = (rtp.ssrc.get(), rtp.seq.get(), rtp.timestamp.get());
        let voice = (rtp.ssrc.get(), rtp.payload_type.get() == EVENT_PAYLOAD_TYPE);
        for nth in 0..2 {
            if ports[nth].contains(&record.to) {
                taken[nth].insert(numbered);
            }
            if ports[nth].contains(&record.from) {
                sent[nth].push((record.at_ms, voice, numbered));
            }
        }
    }
    let mut changes = Vec::new();
    for (from, to) in [(0, 1), (1, 0)] {
        let runs: Vec<_> = sent[from].chunk_by(|one, next| one.1 == next.1).collect();
        for two in runs.windows(2) {
            let ((source, event), (at_ms, voice, _)) = (two[0][0].1, two[1][0]);
            if event && voice == (source, false) {
                let heard: Vec<bool> =
                    two[1].iter().map(|(.., numbered)| taken[to].contains(numbered)).collect();
                let window = (at_ms.saturating_sub(answered_ms), 0);
                changes.extend(window_of(Dim::Digits.row().word, LEGS[to], &heard, window));
            }
        }
    }
    changes
}

/// The changes the parties signalled, `turns`, by the `trace` of a call that
/// ended at `ended_ms`; `runs` say when a party was kept from talking.
pub(super) fn signalled(
    turns: &[Turn],
    trace: &MediaTrace,
    runs: &[LegRun],
    (answered_ms, ended_ms): (u64, u64),
) -> Vec<Change> {
    let mut taken: BTreeMap<Numbered, Vec<(SocketAddr, u64)>> = BTreeMap::new();
    let mut sent: BTreeMap<SocketAddr, Vec<(u64, Numbered)>> = BTreeMap::new();
    let stated = |turn: &Turn| turn.stated.into_iter().flatten().map(|stated| stated.at);
    let own: BTreeSet<SocketAddr> = turns.iter().flat_map(stated).collect();
    for record in trace.records() {
        let Some(rtp) = record.seen.rtp() else { continue };
        let numbered = (rtp.ssrc.get(), rtp.seq.get(), rtp.timestamp.get());
        if own.contains(&record.to) {
            taken.entry(numbered).or_default().push((record.to, record.at_ms));
        }
        if own.contains(&record.from) {
            sent.entry(record.from).or_default().push((record.at_ms, numbered));
        }
    }
    let mut changes = Vec::new();
    for (at, turn) in turns.iter().enumerate() {
        let next = turns.get(at + 1);
        let until_ms = next.map_or(ended_ms, |next| next.asked_ms.min(ended_ms));
        for (from, to) in [(0, 1), (1, 0)] {
            let agreed = turn.stated[from].zip(turn.stated[to]);
            let Some((talks, hears)) = agreed.filter(|(a, b)| a.sends && b.receives) else {
                continue;
            };
            let moves_on = next.and_then(|next| Some((next.stated[to]?, next.asked_ms)));
            let in_time = |(at_ms, _): &&(u64, Numbered)| (turn.from_ms..until_ms).contains(at_ms);
            let owed = sent.get(&talks.at).into_iter().flatten().filter(in_time);
            let was_heard = |(_, numbered): &(u64, Numbered)| {
                let took = taken.get(numbered).into_iter().flatten();
                took.into_iter().any(|(at, at_ms)| arrives(hears, moves_on, *at, *at_ms))
            };
            let heard: Vec<bool> = owed.map(was_heard).collect();
            let shut_ms = shut_ms(runs, LEGS[from], turn.from_ms..until_ms);
            let window = (turn.from_ms.saturating_sub(answered_ms), shut_ms);
            changes.extend(window_of(turn.kind, LEGS[to], &heard, window));
        }
    }
    changes
}

/// Whether what a party that `hears` took on `at` at `at_ms` counts: where it
/// takes its audio, or where the offer it or its peer makes next has it.
fn arrives(hears: Stated, next: Option<(Stated, u64)>, at: SocketAddr, at_ms: u64) -> bool {
    at == hears.at || next.is_some_and(|(next, asked_ms)| at == next.at && at_ms >= asked_ms)
}

/// The change of `kind` toward `to`, at so long after the answer, each packet
/// owed `heard` or not, and the audio the system's description kept unsaid.
fn window_of(kind: &str, to: &str, heard: &[bool], (at_ms, shut_ms): (u64, u64)) -> Option<Change> {
    let ms = |packets: usize| packets as u64 * PTIME_MS;
    let first = heard.iter().position(|heard| *heard);
    let missed = heard.iter().filter(|heard| !**heard).count();
    let change = Change {
        kind: kind.to_owned(),
        to: to.to_owned(),
        at_ms,
        owed_ms: ms(heard.len()) + shut_ms,
        interrupted_ms: ms(first.unwrap_or(heard.len())) + shut_ms,
        missed_ms: ms(missed) + shut_ms,
        never_heard: first.is_none(),
    };
    (change.owed_ms > 0).then_some(change)
}

/// How long within `window` the system's description alone kept the party of
/// `leg` from talking.
fn shut_ms(runs: &[LegRun], leg: &str, window: std::ops::Range<u64>) -> u64 {
    let run = runs.iter().find(|run| run.plan.leg == leg);
    let overlap = |(from_ms, until_ms): &(u64, Option<u64>)| {
        let until_ms = until_ms.unwrap_or(window.end).min(window.end);
        until_ms.saturating_sub((*from_ms).max(window.start))
    };
    run.into_iter().flat_map(|run| &run.shut).map(overlap).sum()
}
