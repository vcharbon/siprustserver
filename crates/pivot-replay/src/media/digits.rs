//! The digits an authored case states (§12.2), held to those each listener
//! heard, in the order pressed: a digit its party's path lost whole was
//! never owed, one the system's description kept from being sent, or the
//! call cut off, was; a digit heard that no one pressed is one too many.
//! Pure.

use std::collections::{BTreeMap, BTreeSet};

use pivot_schema::bundle::Failure;
use pivot_schema::media::{Hears, MediaStream, StreamEvent};
use pivot_schema::placement::Side;
use pivot_schema::PivotV3;

use super::director::LegRun;
use super::figures::{Figures, Peers, StreamFigures};
use super::fold::Start;
use super::path::LegPath;
use super::script;

/// A digit a stream states, pressed at the recording's instant `at_ms`.
#[derive(Debug, Clone, Copy)]
struct Pressed<'r> {
    stream: usize,
    from_leg: &'r str,
    event: usize,
    digit: u8,
    at_ms: u64,
}

impl Pressed<'_> {
    fn lost(&self, heard: Option<u8>) -> Failure {
        Failure::MediaEventLost {
            stream: self.stream,
            from_leg: self.from_leg.to_string(),
            event: self.event,
            digit: self.digit,
            heard,
        }
    }
}

/// A failure for each digit `document` states that the stream's listener
/// did not hear, and, where every event of the case states its digit, for
/// each a leg heard beyond those pressed toward it.
pub(super) fn misheard(
    figures: &Figures,
    runs: &[LegRun],
    peers: &Peers,
    document: &PivotV3,
) -> Vec<Failure> {
    let streams = document.media.as_ref().map(|m| m.streams.as_slice()).unwrap_or_default();
    let authored = streams.iter().any(|stream| stream.play.is_some());
    let told = streams.iter().flat_map(|s| &s.telephone_events).all(|event| event.digit.is_some());
    let mut owed: BTreeMap<(String, Option<&str>), Vec<Pressed<'_>>> = BTreeMap::new();
    let mut lost = Vec::new();
    for (index, stream) in streams.iter().enumerate() {
        let expect = stream.play.as_ref().and_then(|play| play.expect.as_ref());
        let owed_none = expect.is_some_and(|expect| expect.heard != Hears::All);
        if owed_none || stream.sender == Side::Sut {
            continue;
        }
        let came_out = figures.streams.iter().find(|s| s.stream == index);
        let heard_by = came_out.and_then(|s| s.to_leg.clone());
        let only_peer = || peers.get(&stream.leg).and_then(|legs| legs.first().cloned());
        let Some(to) = heard_by.or_else(only_peer) else { continue };
        let on = expect.and_then(|expect| expect.on.as_deref());
        for (pressed, sent) in pressed(index, stream, came_out, runs) {
            match sent {
                Sent::Crossed => {
                    for on in BTreeSet::from([None, on]) {
                        owed.entry((to.clone(), on)).or_default().push(pressed);
                    }
                }
                Sent::Never => lost.push(pressed.lost(None)),
                Sent::LostOnItsPath => {}
            }
        }
    }
    let mut missed: BTreeMap<(usize, usize), Failure> = BTreeMap::new();
    let mut extra = Vec::new();
    let legs = runs.iter().map(|run| (run.plan.leg.clone(), None));
    let held: BTreeSet<(String, Option<&str>)> = owed.keys().cloned().chain(legs).collect();
    for (leg, on) in held {
        let Some(run) = runs.iter().find(|run| run.plan.leg == leg) else { continue };
        let heard: Vec<u8> = run.events_heard(on).iter().map(|event| event.event).collect();
        let mut pressed = owed.remove(&(leg.clone(), on)).unwrap_or_default();
        pressed.sort_by_key(|pressed| pressed.at_ms);
        let digits: Vec<u8> = pressed.iter().map(|pressed| pressed.digit).collect();
        let (wrong, beyond) = aligned(&digits, &heard);
        for (at, heard) in wrong {
            let Some(pressed) = pressed.get(at) else { continue };
            let key = (pressed.stream, pressed.event);
            missed.entry(key).or_insert_with(|| pressed.lost(heard));
        }
        if on.is_none() && authored && told {
            let mut free = owed_to_no_one(&leg, figures, peers, streams);
            for digit in beyond {
                match free.iter().position(|one| *one == digit) {
                    Some(at) => drop(free.remove(at)),
                    None => extra.push(Failure::MediaEventExtra { leg: leg.clone(), digit }),
                }
            }
        }
    }
    lost.into_iter().chain(missed.into_values()).chain(extra).collect()
}

/// The digits `leg` may hear and is not held to: those of the streams only
/// shown, and of those another leg of its call heard.
fn owed_to_no_one(leg: &str, figures: &Figures, peers: &Peers, streams: &[MediaStream]) -> Vec<u8> {
    let toward = |s: &&StreamFigures| {
        let may_hear = peers.get(&s.from_leg).is_some_and(|legs| legs.contains(leg));
        let held = s.expected == Hears::All && s.to_leg.as_deref().is_none_or(|to| to == leg);
        may_hear && !held && s.expected != Hears::Nothing
    };
    let stated = figures.streams.iter().filter(toward).filter_map(|s| streams.get(s.stream));
    stated.flat_map(|s| &s.telephone_events).filter_map(|event| event.digit).collect()
}

/// What became of a digit pressed before the system's side of the path.
enum Sent {
    /// Some of it left the path.
    Crossed,
    LostOnItsPath,
    /// The system's description closed its direction, or its stream ended
    /// first.
    Never,
}

/// The digits `stream`, the document's `index`-th, states, each with what
/// became of it; `came_out` its figures, where it fell due.
fn pressed<'r>(
    index: usize,
    stream: &'r MediaStream,
    came_out: Option<&StreamFigures>,
    runs: &[LegRun],
) -> Vec<(Pressed<'r>, Sent)> {
    let Some(run) = runs.iter().find(|run| run.plan.leg == stream.leg) else { return Vec::new() };
    let played = run.plan.plays.iter().find(|p| p.index == index);
    let planned = played.map(|p| script::events(&p.stream, p.ptime_ms, p.codec));
    let began_ms = run.starts.iter().find_map(|start| match start {
        Start::Played { index: played, due_ms, waited_ms, .. } if *played == index => {
            Some(due_ms.saturating_add(*waited_ms))
        }
        _ => None,
    });
    let of = |(event, stated): (usize, &StreamEvent)| {
        let digit = stated.digit?;
        let after_ms = planned.as_ref().and_then(|p| p.get(event)).map(|p| p.after_ms());
        let at_ms = began_ms.zip(after_ms).map(|(began, after)| began.saturating_add(after));
        let left = came_out.is_some_and(|s| s.events.iter().any(|sent| sent.nth == Some(event)));
        let sent = match (came_out, at_ms) {
            _ if left => Sent::Crossed,
            (Some(s), Some(at_ms)) if !never_sent(s, run, at_ms) => Sent::LostOnItsPath,
            _ => Sent::Never,
        };
        let at_ms = at_ms.unwrap_or(0);
        Some((Pressed { stream: index, from_leg: &stream.leg, event, digit, at_ms }, sent))
    };
    stream.telephone_events.iter().enumerate().filter_map(of).collect()
}

/// Whether the digit of `s` due at `at_ms`, no packet of which left the
/// path, was never sent: past the end of its play, withheld on the system's
/// word or its party's refusal, or on a path that loses nothing with nothing withheld.
fn never_sent(s: &StreamFigures, run: &LegRun, at_ms: u64) -> bool {
    let shut =
        run.shut.iter().chain(&run.declines).any(|(from_ms, until_ms)| {
            at_ms >= *from_ms && until_ms.is_none_or(|until| at_ms < until)
        });
    at_ms >= run.play_ended_ms(s.stream)
        || (shut && s.withheld > 0)
        || (run.plan.path == LegPath::default() && s.withheld == 0)
}

/// `pressed` held to `heard`, each in its order: the places of those not
/// heard, with what was heard in their place, and the digits heard beyond.
/// The most that agree in order are taken as heard.
fn aligned(pressed: &[u8], heard: &[u8]) -> (Vec<(usize, Option<u8>)>, Vec<u8>) {
    let mut longest =
        vec![vec![0usize; heard.len().saturating_add(1)]; pressed.len().saturating_add(1)];
    let at = |longest: &[Vec<usize>], p: usize, h: usize| {
        longest.get(p).and_then(|row| row.get(h)).copied().unwrap_or(0)
    };
    for (p, digit) in pressed.iter().enumerate().rev() {
        for (h, other) in heard.iter().enumerate().rev() {
            let (next_p, next_h) = (p.saturating_add(1), h.saturating_add(1));
            let best = if digit == other {
                at(&longest, next_p, next_h).saturating_add(1)
            } else {
                at(&longest, next_p, h).max(at(&longest, p, next_h))
            };
            if let Some(slot) = longest.get_mut(p).and_then(|row| row.get_mut(h)) {
                *slot = best;
            }
        }
    }
    let (mut wrong, mut beyond) = (Vec::new(), Vec::new());
    let (mut unheard, mut unasked) = (Vec::new(), Vec::new());
    let mut settle = |unheard: &mut Vec<usize>, unasked: &mut Vec<u8>| {
        let mut instead = unasked.drain(..);
        wrong.extend(unheard.drain(..).map(|p| (p, instead.next())));
        beyond.extend(instead);
    };
    let (mut p, mut h) = (0usize, 0usize);
    while let (Some(digit), Some(other)) = (pressed.get(p), heard.get(h)) {
        let (next_p, next_h) = (p.saturating_add(1), h.saturating_add(1));
        if digit == other {
            settle(&mut unheard, &mut unasked);
            (p, h) = (next_p, next_h);
        } else if at(&longest, next_p, h) >= at(&longest, p, next_h) {
            unheard.push(p);
            p = next_p;
        } else {
            unasked.push(*other);
            h = next_h;
        }
    }
    unheard.extend(p..pressed.len());
    unasked.extend(heard.get(h..).unwrap_or_default());
    settle(&mut unheard, &mut unasked);
    (wrong, beyond)
}

#[cfg(test)]
#[path = "digits_tests.rs"]
mod tests;
