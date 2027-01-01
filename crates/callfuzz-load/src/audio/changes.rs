//! What each change of a call cost the party that hears it
//! ([`callfuzz::heard::Change`]), by the packets its parties sent and took:
//! how long that party waited ([`super::waits`]) for what it was owed. Pure.
//!
//! - A party is owed what the other sends from the address it last stated,
//!   where the parties' own descriptions agree to it, but for the millisecond
//!   of the 2xx, whose order the clock does not tell. What a party withheld, or
//!   its own path lost, is owed no one; what the system's description alone kept
//!   it from saying is.
//! - It counts as heard where the listener's description in force has it, or the
//!   one it offers next, once it does.
//! - The answer, a change of what a party says, a digit's end and an offer
//!   accepted each open a stretch that lasts until the next of them. While an
//!   offer waits for its answer the stretch is the exchange's, where the offer
//!   leaves the way open and its sender where it was; elsewhere what is said
//!   meanwhile is owed no one, and how long that lasted is told.
//! - A wait is the change's it began in, however long it lasts, a time the way
//!   was closed meanwhile no part of it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use callfuzz::heard::{Change, Outcome, CLOSING};
use callfuzz::Dim;
use pivot_replay::media::director::LegRun;
use pivot_replay::media::script::EVENT_PAYLOAD_TYPE;
use rtp_trace::{Fate, MediaTrace};

use super::drawn::{Drawn, PTIME_MS};
use super::section::{CALLEE, CALLER};
use super::signalled::{Stated, Turn};
use super::waits::{waits, Packet, Wait};
use crate::lateness::Stalls;

/// The legs of a call's parties.
const LEGS: [&str; 2] = [CALLER, CALLEE];

/// The kind of the time an offer waits for its answer.
const EXCHANGE: &str = "exchange";

/// A packet's numbering, which a relay that does not touch RTP keeps.
type Numbered = (u32, u16, u32);

/// A packet a party sent.
#[derive(Debug, Clone, Copy)]
struct Sent {
    at_ms: u64,
    from: SocketAddr,
    numbered: Numbered,
    /// Whether it carries a telephone event.
    event: bool,
}

/// What the parties of a call sent and took, by its trace. What the generator
/// read late, by the stalls allowed for, was taken as early as it may have been:
/// not before it was sent.
struct Seen {
    sent: [Vec<Sent>; 2],
    taken: BTreeMap<Numbered, Vec<(SocketAddr, u64)>>,
}

impl Seen {
    fn of(trace: &MediaTrace, turns: &[Turn], stalls: &Stalls) -> Self {
        let own = [0, 1].map(|nth: usize| {
            let stated = turns.iter().filter_map(|turn| turn.stated[nth]);
            stated.map(|stated| stated.at).collect::<BTreeSet<SocketAddr>>()
        });
        let mut seen = Self { sent: Default::default(), taken: BTreeMap::new() };
        let mut left_ms = BTreeMap::new();
        for record in trace.records() {
            let Some(rtp) = record.seen.rtp() else { continue };
            let numbered = (rtp.ssrc.get(), rtp.seq.get(), rtp.timestamp.get());
            let event = rtp.payload_type.get() == EVENT_PAYLOAD_TYPE;
            for (nth, own) in own.iter().enumerate() {
                if own.contains(&record.from) {
                    let sent = Sent { at_ms: record.at_ms, from: record.from, numbered, event };
                    seen.sent[nth].push(sent);
                    left_ms.entry(numbered).or_insert(record.at_ms);
                }
                if let (true, Fate::Delivered { at_ms, .. }) =
                    (own.contains(&record.to), record.fate)
                {
                    let at_ms = stalls.arrived_ms(at_ms);
                    seen.taken.entry(numbered).or_default().push((record.to, at_ms));
                }
            }
        }
        for (numbered, taken) in &mut seen.taken {
            let left_ms = left_ms.get(numbered).copied().unwrap_or(0);
            taken.iter_mut().for_each(|(_, at_ms)| *at_ms = left_ms.max(*at_ms));
        }
        seen
    }
}

/// A call to be measured.
#[derive(Clone, Copy)]
pub(super) struct Measured<'c> {
    pub(super) drawn: &'c Drawn,
    /// The changes its parties signalled, its answer first.
    pub(super) turns: &'c [Turn],
    pub(super) runs: &'c [LegRun],
    pub(super) ended_ms: u64,
}

impl<'c> Measured<'c> {
    /// What each change of the call cost, by its `trace`; `stalls` are the times
    /// the generator that recorded it did not run.
    pub(super) fn changes(self, trace: &MediaTrace, stalls: &Stalls) -> Vec<Change> {
        let mut changes = self.by(&Seen::of(trace, self.turns, stalls));
        let read = self.by(&Seen::of(trace, self.turns, &Stalls::default()));
        for (change, read) in changes.iter_mut().zip(read) {
            change.read_ms = read.wait_ms;
        }
        changes
    }

    /// What each change cost by what was `seen`; the same changes whenever the
    /// packets came.
    fn by(self, seen: &'c Seen) -> Vec<Change> {
        let Some(answer) = self.turns.first() else { return Vec::new() };
        let ways = self.ways(seen);
        let mut changes: Vec<Change> =
            ways.iter().flat_map(|way| way.stretches(answer.from_ms)).collect();
        changes.extend(ways.iter().flat_map(|way| way.closings(answer.from_ms)));
        changes
    }

    fn ways(self, seen: &'c Seen) -> [Way<'c>; 2] {
        [(0, 1), (1, 0)].map(|(from, to)| Way { call: self, seen, from, to })
    }

    /// How long each offer waited for its answer, one way of the call each, while
    /// what was said that way was owed no one.
    pub(super) fn unmeasured_ms(self) -> Vec<u64> {
        let nothing = Seen { sent: Default::default(), taken: BTreeMap::new() };
        self.ways(&nothing).iter().flat_map(Way::unmeasured_ms).collect()
    }
}

/// What opens a stretch of one way of a call, and when.
type Opening = (&'static str, u64);

/// A packet one way, whose, and what its listener waited for it.
type Waited = (Packet, Wait);

/// One way of a call: from a party to the other.
struct Way<'c> {
    call: Measured<'c>,
    seen: &'c Seen,
    from: usize,
    to: usize,
}

impl Way<'_> {
    /// What the sender and the listener state in the `nth` turn, where both
    /// agree to this way.
    fn open(&self, nth: usize) -> Option<[Stated; 2]> {
        let turn = self.call.turns.get(nth)?;
        let (sender, listener) = turn.stated[self.from].zip(turn.stated[self.to])?;
        (sender.sends && listener.receives).then_some([sender, listener])
    }

    /// The turn in force at `at_ms`.
    fn turn_at(&self, at_ms: u64) -> Option<usize> {
        self.call.turns.iter().rposition(|turn| turn.from_ms <= at_ms)
    }

    /// Whether the way is open before and after the offer of the `nth` turn, its
    /// sender where it was: the listener hears it wherever the offer has that
    /// listen.
    fn is_kept(&self, nth: usize) -> bool {
        let before = nth.checked_sub(1).and_then(|before| self.open(before));
        before.zip(self.open(nth)).is_some_and(|([was, _], [is, _])| was.at == is.at)
    }

    /// How long the offer of the `nth` turn waited for its answer.
    fn waited_ms(&self, nth: usize) -> u64 {
        let turn = &self.call.turns[nth];
        turn.from_ms - self.asked_ms(nth).min(turn.from_ms)
    }

    /// When the offer of the `nth` turn began to wait, the turn before it in
    /// force.
    fn asked_ms(&self, nth: usize) -> u64 {
        let turns = self.call.turns;
        turns[nth].asked_ms.max(turns[nth - 1].from_ms)
    }

    /// How long each offer waited that closes the way or moves its sender.
    fn unmeasured_ms(&self) -> Vec<u64> {
        let offers = 1..self.call.turns.len();
        let unsettled = offers.filter(|nth| self.open(nth - 1).is_some() && !self.is_kept(*nth));
        unsettled.map(|nth| self.waited_ms(nth)).collect()
    }

    /// Whether what is sent at `at_ms`, in the `nth` turn, is owed.
    fn is_owed(&self, nth: usize, at_ms: u64) -> bool {
        let turns = self.call.turns;
        let asked = turns.get(nth + 1).is_some_and(|next| next.asked_ms <= at_ms);
        at_ms > turns[nth].from_ms && (!asked || self.is_kept(nth + 1))
    }

    /// Whether what the listener took on `at` at `at_ms`, sent in the `nth` turn,
    /// counts.
    fn hears(&self, nth: usize, at: SocketAddr, at_ms: u64) -> bool {
        let is = |nth: usize| {
            let stated = self.call.turns.get(nth).and_then(|turn| turn.stated[self.to]);
            stated.is_some_and(|stated| stated.at == at)
        };
        let now = self.turn_at(at_ms).unwrap_or(nth);
        let asked = self.call.turns.get(now + 1).is_some_and(|next| next.asked_ms <= at_ms);
        is(nth) || is(now) || (asked && is(now + 1))
    }

    /// When the way opens and when it closes, each time it does.
    fn spans(&self) -> Vec<(u64, u64)> {
        let turns = self.call.turns;
        let mut spans: Vec<(u64, u64)> = Vec::new();
        let mut opened: Option<u64> = None;
        for (nth, turn) in turns.iter().enumerate() {
            match (self.open(nth).is_some(), opened) {
                (true, None) => opened = Some(turn.from_ms),
                (false, Some(from_ms)) => {
                    spans.push((from_ms, turn.asked_ms.max(from_ms)));
                    opened = None;
                }
                _ => {}
            }
        }
        spans.extend(opened.map(|from_ms| (from_ms, self.call.ended_ms)));
        spans
    }

    /// The packets sent from the address in force while the way was open, within
    /// one of `spans`, and those the system alone kept unsaid, as if lost.
    fn packets(&self, spans: &[(u64, u64)]) -> Vec<Packet> {
        let within =
            |at_ms: u64| spans.iter().any(|(from, until)| (*from..*until).contains(&at_ms));
        let sent = self.seen.sent[self.from].iter().filter(|sent| within(sent.at_ms));
        let sent = sent.filter_map(|sent| {
            let nth = self.turn_at(sent.at_ms)?;
            (self.open(nth)?[0].at == sent.from).then(|| {
                let took = self.seen.taken.get(&sent.numbered).into_iter().flatten();
                let heard = took.filter(|(at, at_ms)| self.hears(nth, *at, *at_ms));
                Packet {
                    sent_ms: sent.at_ms,
                    heard_ms: heard.map(|(_, at_ms)| *at_ms).min(),
                    owed: self.is_owed(nth, sent.at_ms),
                }
            })
        });
        let mut packets: Vec<Packet> = sent.collect();
        let kept = self.kept_ms().into_iter().filter(|at_ms| within(*at_ms));
        packets.extend(kept.filter_map(|at_ms| {
            let owed = self.is_owed(self.turn_at(at_ms)?, at_ms);
            Some(Packet { sent_ms: at_ms, heard_ms: None, owed })
        }));
        packets.sort_by_key(|packet| packet.sent_ms);
        packets
    }

    /// When a packet was due that the system's description alone kept the sender
    /// from saying, or that it refused to say.
    fn kept_ms(&self) -> Vec<u64> {
        let run = self.call.runs.iter().find(|run| run.plan.leg == LEGS[self.from]);
        let shut = run.into_iter().flat_map(|run| run.shut.iter().chain(&run.declines));
        let due = |(from_ms, until_ms): &(u64, Option<u64>)| {
            (*from_ms..until_ms.unwrap_or(self.call.ended_ms)).step_by(PTIME_MS as usize)
        };
        shut.flat_map(due).collect()
    }

    /// What opens each stretch of the way, in the order they come, in a call
    /// answered at `answered_ms`.
    fn openings(&self, answered_ms: u64) -> Vec<Opening> {
        let talks = self.call.drawn.parties[self.from].talks.iter();
        let said =
            talks.filter_map(|talk| Some((talk.opened_by?.row().word, answered_ms + talk.from_ms)));
        let mut openings: Vec<Opening> = said.collect();
        let voices = self.seen.sent[self.from].windows(2).filter_map(|two| {
            let ends = two[0].event && !two[1].event && two[0].numbered.0 == two[1].numbered.0;
            ends.then_some((Dim::Digits.row().word, two[1].at_ms))
        });
        openings.extend(voices);
        for (nth, turn) in self.call.turns.iter().enumerate() {
            if self.is_kept(nth) {
                openings.push((EXCHANGE, self.asked_ms(nth)));
            }
            openings.extend(self.open(nth).map(|_| (turn.kind, turn.from_ms)));
        }
        openings.retain(|(_, at_ms)| (answered_ms..self.call.ended_ms).contains(at_ms));
        openings.sort_by_key(|(_, at_ms)| *at_ms);
        openings
    }

    /// What each stretch of the way cost its listener; an exchange in which
    /// nothing was owed is none.
    fn stretches(&self, answered_ms: u64) -> Vec<Change> {
        let spans = self.spans();
        let packets = self.packets(&spans);
        let waits = waits(&packets, &spans);
        let waited = packets.into_iter().zip(waits).filter_map(|(p, wait)| Some((p, wait?)));
        let waited: Vec<Waited> = waited.collect();
        let openings = self.openings(answered_ms);
        let until = openings.iter().skip(1).map(|(_, at_ms)| *at_ms).chain([u64::MAX]);
        let stretches = openings.iter().zip(until).map(|((kind, from_ms), until_ms)| {
            let within = |(packet, _): &&Waited| (*from_ms..until_ms).contains(&packet.sent_ms);
            let stretch: Vec<&Waited> = waited.iter().filter(within).collect();
            let missed = stretch.iter().filter(|(packet, _)| packet.heard_ms.is_none()).count();
            let begun = stretch.iter().map(|(_, wait)| wait).filter(|wait| wait.begins);
            Change {
                kind: (*kind).to_owned(),
                to: LEGS[self.to].to_owned(),
                at_ms: from_ms - answered_ms,
                owed_ms: stretch.len() as u64 * PTIME_MS,
                wait_ms: begun.map(|wait| wait.ms).max().unwrap_or(0),
                read_ms: 0,
                missed_ms: missed as u64 * PTIME_MS,
                outcome: outcome(&stretch),
            }
        });
        let nothing = |change: &Change| change.outcome == Outcome::OwedNothing;
        stretches.filter(|change| change.kind != EXCHANGE || !nothing(change)).collect()
    }

    /// How long audio still came the way each time an offer closed it, until the
    /// next is sent that opens it again.
    fn closings(&self, answered_ms: u64) -> Vec<Change> {
        let turns = self.call.turns;
        let closes = |nth: &usize| self.open(nth - 1).is_some() && self.open(*nth).is_none();
        let closing = |nth: usize| {
            let from_ms = turns[nth].from_ms;
            let again = (nth..turns.len()).find(|after| self.open(*after).is_some());
            let until_ms = again.map_or(self.call.ended_ms, |after| turns[after].asked_ms);
            let own = |at| turns.iter().filter_map(|turn| turn.stated[self.to]).any(|s| s.at == at);
            let came = self.seen.taken.values().flatten().filter(|(at, _)| own(*at));
            let came = came.map(|(_, at_ms)| *at_ms);
            let last = came.filter(|at_ms| (from_ms..until_ms).contains(at_ms)).max();
            Change {
                kind: CLOSING.to_owned(),
                to: LEGS[self.to].to_owned(),
                at_ms: from_ms - answered_ms,
                owed_ms: 0,
                wait_ms: last.map_or(0, |at_ms| at_ms - from_ms),
                read_ms: 0,
                missed_ms: 0,
                outcome: Outcome::Closed,
            }
        };
        (1..turns.len()).filter(closes).map(closing).collect()
    }
}

/// What the packets owed in a stretch came to.
fn outcome(stretch: &[&Waited]) -> Outcome {
    let Some((_, first)) = stretch.first() else { return Outcome::OwedNothing };
    match (first.begins, first.ended) {
        (true, false) => Outcome::NeverHeard,
        _ if stretch.iter().any(|(_, wait)| wait.begins) => Outcome::Heard,
        _ => Outcome::InAnEarlierWait,
    }
}
