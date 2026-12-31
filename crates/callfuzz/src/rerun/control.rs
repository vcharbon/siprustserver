//! The plain calls placed in the place of what is left of a failing one: a word
//! that is left may only make a call longer, or add messages to it. One that
//! fails so takes the place of the words where its own messages show that its
//! length, or its count of messages, is what failed it.

use callshapes::generator::SHORT_TALK;

use super::place::Placed;
use super::reduce::Shown;
use super::wire::Wire;
use super::Refused;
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

/// How long the plainest call is held.
const PLAIN_MS: u64 = SHORT_TALK.as_millis() as u64;

/// What makes a plain call as long as `left`, and longer by no less than
/// [`PAST_MS`] where that one ended. A ringing within that is not told apart.
fn as_long(left: &Wire) -> Stretch {
    let up = |ms: u64| ms.next_multiple_of(STEP_MS);
    if !left.answered {
        return Stretch { ring_ms: up(left.ring_ms + PAST_MS), ..Stretch::default() };
    }
    let ring_ms = if left.ring_ms > PAST_MS { up(left.ring_ms) } else { 0 };
    let talk_ms = up(left.talk_ms + PAST_MS).max(PLAIN_MS);
    Stretch { ring_ms, talk_ms, ..Stretch::default() }
}

/// What gives a call as `plain` as many messages as `left`, as many before the
/// answer and after it; none where it has them. One INFO more than that, and
/// than the requests `left` sent, so that it fails at one of them if it does so
/// by their count.
fn as_many(left: &Wire, plain: &Wire) -> Option<Stretch> {
    let short = |has: u64, plain: u64, per: u64| has.saturating_sub(plain).div_ceil(per);
    let rings = short(left.before, plain.before, PER_RING);
    let infos = short(left.after, plain.after, PER_INFO);
    if rings + infos == 0 {
        return None;
    }
    let infos = infos.max(left.requests).max(1) + 1;
    let of = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
    Some(Stretch { rings: of(rings), infos: of(infos), ..Stretch::default() })
}

/// Why `call`, a plain one drawn out `by` a length and failing so, does not
/// show that length: it was over within what the plainest call lasts. None
/// where it does.
fn no_length(by: Stretch, call: &Wire) -> Option<String> {
    let held = by.talk_ms > PLAIN_MS && call.answered && call.talk_ms > PLAIN_MS;
    let rang = by.ring_ms > PAST_MS && call.ring_ms > PAST_MS;
    (!held && !rang)
        .then(|| "it was over within what the plainest call lasts, which fails so too".into())
}

/// Why `call`, a plain one given messages `by` a count and failing so, does not
/// show that count; none where it does: it took as many of the added messages
/// as `left` sent of their kind, one at least, and failed at a later one.
fn no_count(by: Stretch, call: &Wire, left: &Wire) -> Option<String> {
    let at = |taken: u64, all: u64, own: u64, what: &str| match taken {
        0 => Some(format!("a plain call fails so at the first {what} added to it")),
        n if n == all => Some("it took every message added to it, and failed after them".into()),
        n if n < own.max(1) => Some(format!(
            "it took only {n} {what} added to it, and what is left sent {own} like it"
        )),
        _ => None,
    };
    let (rings, heard) = (u64::from(by.rings), call.heard.saturating_sub(1));
    if !call.answered && rings > 0 && heard < rings {
        return at(heard, rings, left.rings.saturating_sub(1), "180");
    }
    if call.infos == 0 {
        return Some("it failed at none of the messages added to it".into());
    }
    at(call.taken, by.infos.into(), left.requests, "INFO")
}

/// A plain call placed, and what it showed.
pub(super) struct Control {
    /// The call in words, `a plain call held 3.2 s`.
    pub what: String,
    pub by: Stretch,
    /// What it was drawn out to, `length`.
    to: &'static str,
    shown: Shown,
    /// The calls of it that failed in another way alone.
    otherwise: usize,
    /// Why it does not show what it was drawn out to though it failed so.
    but: Option<String>,
}

/// The plain calls placed in place of what is left of one.
#[derive(Default)]
pub(super) struct Tried {
    placed: Vec<Control>,
    /// How their messages compare to those of what is left, where no call of as
    /// many was placed.
    beside: Option<String>,
}

/// The step that places what is left of a call, which the plain ones stand for.
pub(super) struct Held<'a> {
    pub sig: &'a str,
    /// What the call showed as drawn.
    pub first: &'a Shown,
    /// Its calls that failed so.
    pub left: &'a Wire,
}

/// Places the `k`th plain call drawn out so.
type PlacePlain<'a> = dyn FnMut(usize, Stretch) -> Result<(Shown, Placed), Refused> + 'a;

/// A plain call as long as those of `held` lasted on the wire, and one of as
/// many messages as they exchanged at the system under test, by the count of
/// the first.
pub(super) fn controls(held: &Held<'_>, place: &mut PlacePlain<'_>) -> Result<Tried, Refused> {
    let left = held.left;
    let by = as_long(left);
    let (shown, placed) = place(1, by)?;
    let plain = Wire::most(&Wire::all(&placed)?).unwrap_or_default();
    let failing = Wire::failing(&placed, held.sig)?;
    let but = held.but(&shown, failing.iter().map(|call| no_length(by, call)));
    let otherwise_of = |shown: &Shown, placed: &Placed| {
        placed.failed(|_| true).saturating_sub(shown.failing + shown.behind)
    };
    let otherwise = otherwise_of(&shown, &placed);
    let length = Control { what: length(by), by, to: "length", otherwise, shown, but };
    let Some(by) = as_many(left, &plain) else {
        let beside = Some("a plain call has as many messages as what is left".into());
        return Ok(Tried { placed: vec![length], beside });
    };
    let (shown, placed) = place(2, by)?;
    let failing = Wire::failing(&placed, held.sig)?;
    let but = held.but(&shown, failing.iter().map(|call| no_count(by, call, left)));
    let calls = if failing.is_empty() { Wire::all(&placed)? } else { failing };
    let messages = Wire::most(&calls).unwrap_or_default().messages();
    let what = format!("a plain call of {messages} messages");
    let otherwise = otherwise_of(&shown, &placed);
    let count = Control { what, by, to: "count", otherwise, shown, but };
    let short = count.passed() && messages < left.messages();
    let beside = short.then(|| {
        format!("what is left had {} messages: the count is not ruled out", left.messages())
    });
    Ok(Tried { placed: vec![length, count], beside })
}

impl Held<'_> {
    /// The first reason of `why`, one for each call that failed so, where they
    /// are as many as hold the failure and those with none are not.
    fn but(&self, shown: &Shown, why: impl Iterator<Item = Option<String>>) -> Option<String> {
        let why: Vec<Option<String>> = why.collect();
        let failing = why.iter().filter(|why| why.is_none()).count();
        let by_it = Shown { failing, ..shown.clone() };
        let not_by_it = shown.holds(self.first) && !by_it.holds(self.first);
        why.into_iter().flatten().next().filter(|_| not_by_it)
    }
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

impl Control {
    /// Whether it fails as often as `first`, by what it was drawn out to.
    fn stands_for(&self, first: &Shown) -> bool {
        self.but.is_none() && self.shown.holds(first)
    }

    fn passed(&self) -> bool {
        self.shown.failing + self.shown.behind + self.otherwise == 0
    }

    /// Its calls that failed another way, or so behind another failure, which
    /// tell nothing of what it was drawn out to.
    fn open(&self) -> Option<String> {
        let other = [
            (self.otherwise, "failed another way"),
            (self.shown.behind, "failed so behind another failure"),
        ];
        let other = other.iter().filter(|(calls, _)| *calls > 0);
        let other: Vec<String> = other.map(|(calls, how)| format!("{calls} {how}")).collect();
        (!other.is_empty()).then(|| other.join(", "))
    }

    /// What it showed, in place of the words that stay.
    fn told(&self) -> String {
        let Self { what, to, shown, .. } = self;
        let so = format!("{what} failed so in {} of {}", shown.failing, shown.calls);
        match (&self.but, self.open()) {
            (Some(but), _) => format!("{so}, but {but}: the {to} is not shown"),
            (None, Some(open)) => format!("{so} ({open}: the {to} is not ruled out)"),
            (None, None) => so,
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

    /// Those that stand for the cause.
    pub(super) fn same(&self, first: &Shown) -> Vec<&Control> {
        self.placed.iter().filter(|control| control.stands_for(first)).collect()
    }

    /// What was tried in place of the words that stay.
    pub(super) fn none_of_it(&self) -> String {
        if self.placed.is_empty() {
            return "no plain call was tried in place of these words: they may only make the call \
                    longer, or add messages to it"
                .into();
        }
        let tried = self.placed.iter().map(Control::told).chain(self.beside.clone());
        format!("tried in their place: {}", tried.collect::<Vec<_>>().join("; "))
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
