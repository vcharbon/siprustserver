//! The plain calls placed in the place of what is left of a failing one: a word
//! that is left may only make a call longer, or add messages to it.

use std::collections::BTreeSet;

use callshapes::generator::SHORT_TALK;
use sip_message::sniff;

use super::place::Placed;
use super::reduce::Shown;
use super::Refused;
use crate::out::{Datagram, Fault};
use crate::Stretch;

/// What a plain call lasts beyond the call it stands for, so that it is past
/// the instant that one failed at.
const PAST_MS: u64 = 500;
/// The step its length is rounded up to.
const STEP_MS: u64 = 100;
/// The datagrams of a ringing and of an INFO with its answer, each crossing the
/// system under test.
const PER_RING: u64 = 2;
const PER_INFO: u64 = 4;

/// What the messages of some calls state of them, up to their answer and from
/// it on: the longest of them, and the most messages.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Wire {
    /// From the first message to the answer, or to the last where none came.
    pub ring_ms: u64,
    /// From the answer to the last message.
    pub talk_ms: u64,
    /// The datagrams the system under test took or sent on any leg.
    pub before: u64,
    pub after: u64,
    pub answered: bool,
    /// The requests their parties sent.
    pub sent: BTreeSet<String>,
}

impl Wire {
    /// Of the calls of `placed`, or of those that show `sig`.
    pub(super) fn of(placed: &Placed, sig: Option<&str>) -> Result<Self, Refused> {
        let log = placed.log()?;
        let shows = |call: &str| {
            let of_call = |f: &&crate::out::Finding| f.call_id.as_deref() == Some(call);
            sig.is_none_or(|sig| placed.findings.iter().filter(of_call).any(|f| f.sig == sig))
        };
        let calls = log.calls.iter().filter(|(call, _)| shows(call));
        Ok(calls
            .fold(Self::default(), |most, (_, datagrams)| most.or_more(Self::of_call(datagrams))))
    }

    fn or_more(self, other: Self) -> Self {
        Self {
            ring_ms: self.ring_ms.max(other.ring_ms),
            talk_ms: self.talk_ms.max(other.talk_ms),
            before: self.before.max(other.before),
            after: self.after.max(other.after),
            answered: self.answered || other.answered,
            sent: &self.sent | &other.sent,
        }
    }

    pub(super) fn of_call(datagrams: &[Datagram]) -> Self {
        let crossed = || datagrams.iter().filter(|d| d.fault != Some(Fault::Dropped));
        let times = || crossed().map(|d| d.t_ms);
        let (Some(first), Some(last)) = (times().min(), times().max()) else {
            return Self::default();
        };
        let answer = crossed().position(|d| {
            sniff::resp_status(&d.raw).is_some_and(|status| (200..300).contains(&status))
                && sniff::cseq_method_token(&d.raw).is_some_and(|method| method == "INVITE")
        });
        let crossing = crossed().count();
        let before = answer.unwrap_or(crossing);
        let answered_at = answer.and_then(|n| times().nth(n)).unwrap_or(last);
        Self {
            ring_ms: answered_at - first,
            talk_ms: last - answered_at,
            before: before as u64,
            after: (crossing - before) as u64,
            answered: answer.is_some(),
            sent: sent(datagrams),
        }
    }

    fn messages(&self) -> u64 {
        self.before + self.after
    }

    /// What makes a plain call as long, and longer by no less than [`PAST_MS`]
    /// where this one ended. A ringing within that is not told apart.
    fn as_long(&self) -> Stretch {
        let up = |ms: u64| ms.next_multiple_of(STEP_MS);
        if !self.answered {
            return Stretch { ring_ms: up(self.ring_ms + PAST_MS), ..Stretch::default() };
        }
        let ring_ms = if self.ring_ms > PAST_MS { up(self.ring_ms) } else { 0 };
        let talk_ms = up(self.talk_ms + PAST_MS).max(SHORT_TALK.as_millis() as u64);
        Stretch { ring_ms, talk_ms, ..Stretch::default() }
    }

    /// What gives a call as `plain` as many messages as this one, as many
    /// before the answer and after it; none where it has them.
    fn as_many(&self, plain: &Self) -> Option<Stretch> {
        let short = |has: u64, plain: u64, per: u64| {
            u32::try_from(has.saturating_sub(plain).div_ceil(per)).unwrap_or(u32::MAX)
        };
        let rings = short(self.before, plain.before, PER_RING);
        let infos = short(self.after, plain.after, PER_INFO);
        let by = Stretch { rings, infos, ..Stretch::default() };
        (!by.is_none()).then_some(by)
    }
}

/// The requests the parties of a call sent, of its `datagrams`: the caller sent
/// the first of them, and the first of any leg but its own went to a callee.
fn sent(datagrams: &[Datagram]) -> BTreeSet<String> {
    let caller = datagrams.first().map(|d| d.src);
    let party_of = |leg: &str| {
        let first = datagrams.iter().find(|d| d.leg == leg)?;
        Some(if Some(first.src) == caller { first.src } else { first.dst })
    };
    let own = datagrams.iter().filter(|d| party_of(&d.leg) == Some(d.src));
    own.filter_map(|d| sniff::req_method(&d.raw)).collect()
}

/// A plain call placed, and what it showed.
pub(super) struct Control {
    /// The call in words, `a plain call held 3.2 s`.
    pub what: String,
    pub by: Stretch,
    shown: Shown,
    /// The calls of it that failed in another way alone.
    otherwise: usize,
}

/// The plain calls placed in place of what is left of one.
#[derive(Default)]
pub(super) struct Tried {
    placed: Vec<Control>,
    /// How their messages compare to those of what is left, where no call of as
    /// many was placed.
    beside: Option<String>,
}

/// Places the `k`th plain call drawn out so.
type PlacePlain<'a> = dyn FnMut(usize, Stretch) -> Result<(Shown, Placed), Refused> + 'a;

/// A plain call as long as those of `left` lasted on the wire, and one of as
/// many messages as they exchanged at the system under test, by the count of
/// the first.
pub(super) fn controls(left: &Wire, place: &mut PlacePlain<'_>) -> Result<Tried, Refused> {
    let by = left.as_long();
    let (shown, placed) = place(1, by)?;
    let plain = Wire::of(&placed, None)?;
    let length = Control { what: length(by), by, otherwise: otherwise(&shown, &placed), shown };
    let Some(by) = left.as_many(&plain) else {
        let beside = Some("a plain call has as many messages as what is left".into());
        return Ok(Tried { placed: vec![length], beside });
    };
    let (shown, placed) = place(2, by)?;
    let messages = Wire::of(&placed, None)?.messages();
    let what = format!("a plain call of {messages} messages");
    let count = Control { what, by, otherwise: otherwise(&shown, &placed), shown };
    let short = messages < left.messages();
    let beside = short.then(|| format!("what is left had {} messages", left.messages()));
    Ok(Tried { placed: vec![length, count], beside })
}

fn otherwise(shown: &Shown, placed: &Placed) -> usize {
    placed.failed(|_| true).saturating_sub(shown.failing + shown.behind)
}

/// The plain call drawn out `by` a length, in words.
fn length(by: Stretch) -> String {
    let seconds = |ms: u64| format!("{:.1} s", ms as f64 / 1000.0);
    match (by.ring_ms, by.talk_ms) {
        (0, talk) => format!("a plain call held {}", seconds(talk)),
        (ring, 0) => format!("a plain call that rang {}", seconds(ring)),
        (ring, talk) => {
            format!("a plain call that rang {} and was held {}", seconds(ring), seconds(talk))
        }
    }
}

impl Tried {
    /// A line for each, the step after `n` first.
    pub(super) fn lines(&self, n: usize) -> Vec<String> {
        let line = |(k, control): (usize, &Control)| {
            let otherwise = match control.otherwise {
                0 => String::new(),
                calls => format!(" ({calls} failed another way)"),
            };
            format!("  {}. {}{otherwise} with {}", n + 1 + k, control.shown.told(), control.what)
        };
        self.placed.iter().enumerate().map(line).collect()
    }

    /// Those that fail as often as `first`.
    pub(super) fn same(&self, first: &Shown) -> Vec<&Control> {
        self.placed.iter().filter(|control| control.shown.holds(first)).collect()
    }

    /// What was tried in place of the words that stay.
    pub(super) fn none_of_it(&self) -> String {
        let tried =
            |control: &Control| format!("{} failed so in {}", control.what, control.shown.told());
        let tried: Vec<String> = self.placed.iter().map(tried).collect();
        match (&tried[..], &self.beside) {
            ([], _) => "no plain call was tried in place of these words: they may only make the \
                        call longer, or add messages to it"
                .into(),
            (tried, None) => format!("tried in their place: {}", tried.join(", ")),
            (tried, Some(beside)) => {
                format!("tried in their place: {}; {beside}", tried.join(", "))
            }
        }
    }
}

/// That each of `same`, one or two, fails so.
pub(super) fn fail_so(same: &[&Control]) -> String {
    let whats: Vec<&str> = same.iter().map(|control| control.what.as_str()).collect();
    match &whats[..] {
        [one, other] => format!("{one} fails so, and so does {other}"),
        whats => format!("{} fails so", whats.join(", ")),
    }
}

#[cfg(test)]
mod tests;
