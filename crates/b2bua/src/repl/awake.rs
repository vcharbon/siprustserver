//! [`Awake`] — how long this node ran since an instant: the wall time less
//! the gaps its heartbeat could not beat through, a process or host freeze or
//! a starved runtime. The backup's silence judgements count this time only, so
//! a freeze shared with the peer it hears, thawing both, reads as no silence
//! of the peer.
//!
//! A heartbeat task beats every [`BEAT`] on the runtime the pullers run on. A
//! beat later than [`GAP_SLACK`] after the one before closes a gap: the time
//! past one beat is time the node was not running. A handle with no heartbeat
//! reads the wall time. A gap still open, the heartbeat not having beaten
//! since the thaw, is no excuse for a pure read but one on the heartbeat's own
//! runtime, where the read shows the runtime runs again; a bound waits one more beat
//! for it to close, and reads the wall time when it does not, so a dead
//! heartbeat never holds a judgement back.

use std::collections::VecDeque;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

/// How often the heartbeat beats.
pub const BEAT: Duration = Duration::from_millis(100);
/// How late a beat may come after the one before it and still close no gap.
pub const GAP_SLACK: Duration = Duration::from_millis(250);
/// How many closed gaps are kept, the oldest dropped first: no bound looks
/// back past a few of them.
const GAPS_KEPT: usize = 32;

/// This node's running time (module doc). Cheap to clone; every clone reads
/// the one record.
#[derive(Clone)]
pub struct Awake(Arc<watch::Sender<Record>>);

#[derive(Clone, Debug, Default)]
struct Record {
    /// When the heartbeat last beat; `None` while no heartbeat runs.
    last_beat: Option<Instant>,
    /// The closed gaps, oldest first, each `(start, end)`.
    gaps: VecDeque<(Instant, Instant)>,
    /// Since when the node is held frozen, a harness's seam.
    held_since: Option<Instant>,
}

impl Default for Awake {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(Record::default())))
    }
}

impl Awake {
    /// Run the heartbeat on the current runtime from now on, as a task that
    /// ends once every handle is dropped; once only, a later call does
    /// nothing.
    pub fn start(&self) {
        let started = self.0.send_if_modified(|r| {
            let first = r.last_beat.is_none();
            r.last_beat.get_or_insert_with(Instant::now);
            first
        });
        if started {
            observe::spawn_keeping_node(heartbeat(Arc::downgrade(&self.0)));
        }
    }

    /// How long this node ran from `from` to now: closed gaps, and the time
    /// held frozen, do not count.
    pub fn ran_since(&self, from: Instant) -> Duration {
        let now = Instant::now();
        let record = self.0.borrow();
        let mut ran = now.saturating_duration_since(from);
        let held = record.held_since.map(|start| (start, now));
        for (start, end) in record.gaps.iter().copied().chain(held) {
            ran = ran.saturating_sub(overlap((start, end), (from, now)));
        }
        ran
    }

    /// As [`ran_since`](Self::ran_since), read on the runtime the heartbeat
    /// beats on: there a gap still open is time that runtime did not run, the
    /// read itself running where the late beat would have.
    pub fn ran_since_on_its_runtime(&self, from: Instant) -> Duration {
        let now = Instant::now();
        let open = if self.gap_open() { self.0.borrow().last_beat } else { None };
        let open = open.map(|at| (at + BEAT, now));
        let ran = self.ran_since(from);
        open.map_or(ran, |gap| ran.saturating_sub(overlap(gap, (from, now))))
    }

    /// Resolves once this node ran `bound` since `from`. A gap open when it
    /// would resolve is given one beat to close first.
    pub async fn ran_for(&self, from: Instant, bound: Duration) {
        let mut waited_for_beat = false;
        loop {
            let ran = self.ran_since(from);
            if ran < bound {
                tokio::time::sleep(bound - ran).await;
                waited_for_beat = false;
            } else if self.gap_open() && !waited_for_beat {
                tokio::time::sleep(BEAT + GAP_SLACK).await;
                waited_for_beat = true;
            } else {
                return;
            }
        }
    }

    /// Hold the node frozen from now: the time until [`release`](Self::release)
    /// counts as not running. A harness's seam for a process freeze, whose
    /// node keeps polling its tasks meanwhile.
    pub fn hold(&self) {
        self.0.send_modify(|r| {
            r.held_since.get_or_insert_with(Instant::now);
        });
    }

    /// End a [`hold`](Self::hold): the time held is a closed gap.
    pub fn release(&self) {
        let now = Instant::now();
        self.0.send_modify(|r| {
            if let Some(start) = r.held_since.take() {
                r.close_gap(start, now);
            }
            if r.last_beat.is_some() {
                r.last_beat = Some(now);
            }
        });
    }

    /// The last closed gap, `(start, end)`; `None` before the first.
    pub fn last_gap(&self) -> Option<(Instant, Instant)> {
        self.0.borrow().gaps.back().copied()
    }

    /// Whether this node reads as not running now: held frozen, or its
    /// heartbeat late past `GAP_SLACK`, a gap the next beat closes.
    pub fn not_running(&self) -> bool {
        self.0.borrow().held_since.is_some() || self.gap_open()
    }

    /// Whether the heartbeat has not beaten for longer than [`GAP_SLACK`],
    /// the node not held.
    fn gap_open(&self) -> bool {
        let record = self.0.borrow();
        record.held_since.is_none() && record.last_beat.is_some_and(|at| at.elapsed() > GAP_SLACK)
    }
}

impl Record {
    fn close_gap(&mut self, start: Instant, end: Instant) {
        if end > start {
            self.gaps.push_back((start, end));
        }
        while self.gaps.len() > GAPS_KEPT {
            self.gaps.pop_front();
        }
    }

    /// One beat now: a late one closes the gap past one beat.
    fn beat(&mut self, now: Instant) {
        if self.held_since.is_some() {
            return;
        }
        if let Some(last) = self.last_beat {
            if now.saturating_duration_since(last) > GAP_SLACK {
                self.close_gap(last + BEAT, now);
            }
        }
        self.last_beat = Some(now);
    }
}

/// The time `a` and `b` share.
fn overlap(a: (Instant, Instant), b: (Instant, Instant)) -> Duration {
    let start = a.0.max(b.0);
    let end = a.1.min(b.1);
    end.saturating_duration_since(start)
}

/// Beat into `record` every [`BEAT`] while a handle holds it.
async fn heartbeat(record: Weak<watch::Sender<Record>>) {
    loop {
        tokio::time::sleep(BEAT).await;
        let Some(record) = record.upgrade() else { return };
        record.send_modify(|r| r.beat(Instant::now()));
    }
}

#[cfg(test)]
mod tests;
