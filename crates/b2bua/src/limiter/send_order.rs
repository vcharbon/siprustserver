//! [`SendOrder`] — which of the waiting calls the next release or refresh
//! request carries, and when it may leave: one request at a time, at most a
//! number of calls and [`MAX_BYTES`] of body.
//!
//! A request with no usable answer may be one of its calls' doing, or the
//! limiter's. Its calls wait behind every other that waits then, an eighth of
//! them a request, never again with a call of another request: so a call that
//! draws no answer is alone within a few requests, and what waits with it is
//! answered meanwhile. The next requests carry at most an eighth too, eight
//! times more at each answer, so an outage breaks up few calls and its end
//! finds the others in few requests.
//!
//! The calls never sent and the calls left without an answer back off apart:
//! one that never draws an answer costs a call queued later one request's
//! budget at most, once a backoff. A backoff doubles with each consecutive
//! failure and an answer ends it. No number of unanswered requests gives a
//! call up, its lease does, and the end of an outage the breaker saw
//! ([`SendOrder::limiter_is_back`]) clears them all. A call the limiter answers with an error, alone,
//! [`REFUSALS_ALONE`] times is given up.

use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use tokio::time::Instant;

/// Most body bytes one request carries, a lone call's aside: a twentieth of
/// what the limiter reads ([`http_net::MAX_BODY_BYTES`]).
const MAX_BYTES: usize = http_net::MAX_BODY_BYTES / 20;

/// How many requests a request with no usable answer is sent again as.
const SPLIT: usize = 8;

/// How many refusals of a call sent alone give it up.
const REFUSALS_ALONE: u32 = 3;

/// The wait behind the first failed request.
pub(super) const BACKOFF_INITIAL: Duration = Duration::from_millis(200);

/// The longest wait between two requests while the limiter keeps failing.
pub(super) const BACKOFF_MAX: Duration = Duration::from_secs(5);

/// The order the waiting calls, each named by an `I` of its age, are sent in.
/// The owner keeps the calls: one it no longer holds is skipped.
pub(super) struct SendOrder<I> {
    /// The most calls a request carries.
    max: usize,
    /// The most the next one carries.
    size: usize,
    /// The calls never sent, oldest first.
    unsent: BTreeSet<I>,
    /// What was sent and got no usable answer, each a request at most.
    doubted: VecDeque<Doubted<I>>,
    /// The youngest unsent call that waited when the last request failed: the
    /// doubted go behind it.
    behind: Option<I>,
    in_flight: Option<InFlight<I>>,
    unsent_pace: Pace,
    doubted_pace: Pace,
}

/// Calls of one request that got no usable answer.
struct Doubted<I> {
    calls: Vec<I>,
    /// How many times the limiter refused them, once a call is alone.
    refused_alone: u32,
}

struct InFlight<I> {
    lane: Lane,
    sent: Doubted<I>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    Unsent,
    Doubted,
}

/// When a lane may send again.
#[derive(Clone, Copy, Default)]
struct Pace {
    /// Its consecutive failures.
    failures: u32,
    /// Nothing leaves before this instant.
    retry_at: Option<Instant>,
}

impl Pace {
    /// One more failure: a backoff from now, `floor` at least.
    fn failed(&mut self, floor: Duration) {
        self.failures = self.failures.saturating_add(1);
        let wait = backoff(self.failures).max(floor);
        self.retry_at = Some(sip_clock::deadline::from_now(wait));
    }

    fn is_due(&self, now: Instant) -> bool {
        self.retry_at.is_none_or(|at| at <= now)
    }
}

/// When a request may leave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Next {
    /// No call waits.
    Never,
    /// Now: a call waits behind no failure.
    Now,
    /// At the end of a backoff, now when it is past.
    At(Instant),
}

impl<I: Ord + Clone> SendOrder<I> {
    /// No call, requests of at most `max` calls.
    pub(super) fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            size: max.max(1),
            unsent: BTreeSet::new(),
            doubted: VecDeque::new(),
            behind: None,
            in_flight: None,
            unsent_pace: Pace::default(),
            doubted_pace: Pace::default(),
        }
    }

    /// `call` waits to be sent.
    pub(super) fn add(&mut self, call: I) {
        self.unsent.insert(call);
    }

    /// The owner no longer holds `call`.
    pub(super) fn remove(&mut self, call: &I) {
        self.unsent.remove(call);
    }

    /// Forget every call.
    pub(super) fn clear(&mut self) {
        self.unsent.clear();
        self.doubted.clear();
        self.in_flight = None;
    }

    /// Forget every backoff: the doubted go now, behind every other call.
    pub(super) fn hurry(&mut self) {
        self.unsent_pace = Pace::default();
        self.doubted_pace = Pace::default();
        self.behind = self.unsent.last().cloned();
    }

    /// The limiter answers again behind an outage, which is what the doubted
    /// met: those the owner still `holds` wait as if never sent.
    pub(super) fn limiter_is_back(&mut self, holds: impl Fn(&I) -> bool) {
        self.hurry();
        self.size = self.max;
        let met_it = self.doubted.drain(..).flat_map(|doubted| doubted.calls);
        self.unsent.extend(met_it.filter(holds));
    }

    /// When a request may leave.
    pub(super) fn next(&self) -> Next {
        let unsent = (!self.unsent.is_empty()).then_some(self.unsent_pace);
        let doubted = (!self.doubted.is_empty()).then_some(self.doubted_pace);
        let paces = || [unsent, doubted].into_iter().flatten();
        if paces().any(|pace| pace.retry_at.is_none()) {
            return Next::Now;
        }
        paces().filter_map(|pace| pace.retry_at).min().map_or(Next::Never, Next::At)
    }

    /// The calls of the next request, in flight from now; `None` when none may
    /// leave. `bytes` is what a call takes of the body, `None` for one its
    /// owner no longer holds.
    pub(super) fn take(&mut self, bytes: impl Fn(&I) -> Option<usize>) -> Option<Vec<I>> {
        self.drop_the_gone(&bytes);
        let now = Instant::now();
        let lane = self.lane(now)?;
        let sent = match lane {
            Lane::Unsent => {
                let fits = self.fits(self.unsent.iter().map(|call| bytes(call).unwrap_or(0)));
                let calls = std::iter::from_fn(|| self.unsent.pop_first()).take(fits).collect();
                Doubted { calls, refused_alone: 0 }
            }
            Lane::Doubted => {
                let Doubted { calls, refused_alone } = self.doubted.pop_front()?;
                let fits = self.fits(calls.iter().map(|call| bytes(call).unwrap_or(0)));
                let mut waiting = calls.into_iter();
                let calls = waiting.by_ref().take(fits).collect();
                let rest: Vec<I> = waiting.collect();
                if !rest.is_empty() {
                    self.doubted.push_front(Doubted { calls: rest, refused_alone: 0 });
                }
                Doubted { calls, refused_alone }
            }
        };
        let calls = sent.calls.clone();
        self.in_flight = Some(InFlight { lane, sent });
        Some(calls)
    }

    /// The limiter answered the request in flight.
    pub(super) fn answered(&mut self) {
        let Some(InFlight { lane, .. }) = self.in_flight.take() else { return };
        self.size = self.size.saturating_mul(SPLIT).min(self.max);
        self.unsent_pace = Pace::default();
        if lane == Lane::Doubted {
            self.doubted_pace = Pace::default();
        }
    }

    /// The request in flight got no answer, or its sender panicked: a backoff,
    /// `floor` at least.
    pub(super) fn unanswered(&mut self, floor: Duration) {
        match self.in_flight.take() {
            Some(InFlight { lane, sent }) => {
                self.back_off(lane, floor);
                self.split(sent);
            }
            None => self.back_off(Lane::Unsent, floor),
        }
    }

    /// The limiter answered the request in flight with an error: several calls
    /// may go again at once, one alone behind a backoff, `floor` at least. The
    /// call to give up, once refused alone for the last time.
    pub(super) fn refused(&mut self, floor: Duration) -> Option<I> {
        let InFlight { lane, mut sent } = self.in_flight.take()?;
        if let [alone] = sent.calls.as_slice() {
            sent.refused_alone = sent.refused_alone.saturating_add(1);
            if sent.refused_alone >= REFUSALS_ALONE {
                return Some(alone.clone());
            }
            self.back_off(lane, floor);
        }
        self.split(sent);
        None
    }

    /// Drop what the owner no longer holds from the head of the doubted.
    fn drop_the_gone(&mut self, bytes: impl Fn(&I) -> Option<usize>) {
        while let Some(first) = self.doubted.front_mut() {
            first.calls.retain(|call| bytes(call).is_some());
            if !first.calls.is_empty() {
                return;
            }
            self.doubted.pop_front();
        }
    }

    /// The lane that sends now: the doubted behind every call that waited when
    /// they failed, and before the ones queued since, so neither starves.
    fn lane(&self, now: Instant) -> Option<Lane> {
        let unsent = self.unsent.first().filter(|_| self.unsent_pace.is_due(now));
        let doubted = !self.doubted.is_empty() && self.doubted_pace.is_due(now);
        match (unsent, doubted) {
            (Some(first), true) if self.behind.as_ref().is_some_and(|last| first <= last) => {
                Some(Lane::Unsent)
            }
            (_, true) => Some(Lane::Doubted),
            (Some(_), false) => Some(Lane::Unsent),
            (None, false) => None,
        }
    }

    /// `lane` failed. The unsent failing holds the doubted as long: they go
    /// behind it.
    fn back_off(&mut self, lane: Lane, floor: Duration) {
        match lane {
            Lane::Unsent => {
                self.unsent_pace.failed(floor);
                if self.doubted_pace.retry_at < self.unsent_pace.retry_at {
                    self.doubted_pace = self.unsent_pace;
                }
            }
            Lane::Doubted => self.doubted_pace.failed(floor),
        }
    }

    /// `failed` waits behind every other call, an eighth of it a request.
    fn split(&mut self, failed: Doubted<I>) {
        self.size = failed.calls.len().div_ceil(SPLIT).max(1);
        self.behind = self.unsent.last().cloned();
        let refused_alone = failed.refused_alone;
        self.doubted.extend(
            failed
                .calls
                .chunks(self.size)
                .map(|calls| Doubted { calls: calls.to_vec(), refused_alone }),
        );
    }

    /// How many of the calls waiting, each of so many body bytes, the next
    /// request carries: at least one of them.
    fn fits(&self, bytes: impl Iterator<Item = usize>) -> usize {
        let mut total = 0usize;
        bytes
            .take(self.size)
            .enumerate()
            .take_while(|(i, bytes)| {
                total = total.saturating_add(*bytes);
                *i == 0 || total <= MAX_BYTES
            })
            .count()
    }
}

/// The wait after `failures` consecutive failed requests.
fn backoff(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    BACKOFF_INITIAL.saturating_mul(1 << doublings).min(BACKOFF_MAX)
}

#[cfg(test)]
mod tests;
