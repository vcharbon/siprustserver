//! The media record ([`MediaRecord`]): what a relay session carried and how
//! its release ended, one for each release the worker's command queue
//! settles, answered or given up. The record is written off the call's path:
//! the queue hands it to a bounded buffer and never waits, and a supervised
//! task of the worker's writes the buffer to the sink the host gives with
//! its relay ([`MediaRelay::with_records`]). A full buffer drops the record,
//! and so does a sink that refuses it or panics; each record handed is
//! counted once, written or dropped by its reason ([`RelayCounts`]), the
//! first drop said at warn. A sink slower than the releases costs records,
//! never a call's teardown nor a command's send. The worker dedupes nothing
//! (ADR-0055 §5): a consumer dedupes on the incarnation, as for the CDR.
//!
//! [`MediaRelay::with_records`]: super::MediaRelay::with_records
//! [`RelayCounts`]: super::RelayCounts

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;
use sip_clock::Clock;
use tokio::sync::{mpsc, Mutex, Notify};
use tokio::time::Instant;

use super::port::{SessionReport, SideReport};
use super::queue::supervised;

/// The records a worker's buffer holds when the host has no reason to state
/// its own bound: 1 024.
pub const DEFAULT_RECORD_BOUND: NonZeroUsize = match NonZeroUsize::new(1024) {
    Some(bound) => bound,
    None => NonZeroUsize::MIN,
};

/// What one relay session carried and how its release ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MediaRecord {
    /// The session's name: the incarnation of the call it was opened for,
    /// as the call's CDR carries it (`CdrRecord::incarnation`).
    pub incarnation: String,
    /// The relay pair the session was opened on.
    pub pair: String,
    /// When the release was answered or given up, in epoch milliseconds of
    /// the worker's clock.
    pub at: i64,
    pub end: SessionEnd,
    /// What the side facing the a-leg carried, as the relay reported it;
    /// `None` with no report of it.
    pub caller: Option<SideReport>,
    /// What the side facing every dialled leg carried, as the relay
    /// reported it; `None` with no report of it.
    pub callee: Option<SideReport>,
}

/// How a session's release ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEnd {
    /// The relay released the session and reported what it carried.
    Released,
    /// The relay released the session and reported no side of it.
    Unreported,
    /// The relay held no session of that name: it let the session go on
    /// its own, or an earlier send of this release reached it and that
    /// answer was lost.
    NotHeld,
    /// The relay refused the release, and may still hold the session.
    Refused,
    /// No send of the release was answered within the retry bound, or a
    /// planned exit's flush gave it up: the relay's timeouts free the
    /// session.
    GivenUp,
}

impl SessionEnd {
    /// How a release the relay answered `report` ended.
    pub(crate) fn of_report(report: &SessionReport) -> Self {
        match (report.caller, report.callee) {
            (None, None) => Self::Unreported,
            _ => Self::Released,
        }
    }
}

/// The sink a host gives the worker for its media records.
#[async_trait]
pub trait MediaRecordSink: Send + Sync {
    /// Write `record`; `Err` says why it is not written.
    async fn write(&self, record: &MediaRecord) -> Result<(), RecordRefused>;
}

/// A sink did not write a record; the text says why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("media record refused: {0}")]
pub struct RecordRefused(pub String);

/// What a worker's record buffer counted over its life.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RecordCounts {
    pub(crate) written: u64,
    pub(crate) dropped_full: u64,
    pub(crate) dropped_refused: u64,
    pub(crate) restarts: u64,
}

/// The counts and the backlog the buffer's two ends share.
#[derive(Default)]
struct Tally {
    written: AtomicU64,
    dropped_full: AtomicU64,
    dropped_refused: AtomicU64,
    restarts: AtomicU64,
    /// Records handed to the buffer and not yet counted written or dropped.
    pending: AtomicU64,
    /// Woken each time `pending` reaches zero.
    settled: Notify,
    /// Set at the first drop: that one alone is said at warn.
    warned: AtomicBool,
}

impl Tally {
    /// One record dropped, `count` its reason's counter, for `why`.
    fn dropped(&self, count: &AtomicU64, why: &str) {
        count.fetch_add(1, Ordering::Relaxed);
        if self.warned.swap(true, Ordering::Relaxed) {
            tracing::debug!(why, "media record dropped");
        } else {
            tracing::warn!(
                why,
                "media record dropped; later drops are counted in the relay counts, said at debug"
            );
        }
    }
}

/// The hand-off end of a worker's record buffer: where the command queue
/// puts each release's record, stamped on the worker's clock.
pub(crate) struct Recorder {
    tx: mpsc::Sender<MediaRecord>,
    pair: String,
    clock: Clock,
    tally: Arc<Tally>,
}

/// The task that writes a worker's record buffer to its sink.
pub(crate) type RecordDrain = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

impl Recorder {
    /// A buffer of `bound` records of the relay pair `pair`, stamped on
    /// `clock`, and the task that writes it to `sink` until the recorder is
    /// dropped; a write that panics is counted and the task started again.
    pub(crate) fn start(
        sink: Arc<dyn MediaRecordSink>,
        bound: NonZeroUsize,
        pair: &str,
        clock: Clock,
    ) -> (Self, RecordDrain) {
        #[expect(clippy::disallowed_methods, reason = "a NonZeroUsize bound is not zero")]
        let (tx, rx) = mpsc::channel(bound.get());
        let tally = Arc::new(Tally::default());
        let rx = Arc::new(Mutex::new(rx));
        let (writing, restarted) = (tally.clone(), tally.clone());
        let body = move || drained(rx.clone(), sink.clone(), writing.clone());
        let recover = move || {
            restarted.restarts.fetch_add(1, Ordering::Relaxed);
            tracing::error!("media record writer panicked; restarting it");
        };
        let drain: RecordDrain = Box::pin(supervised(body, recover));
        (Self { tx, pair: pair.to_owned(), clock, tally }, drain)
    }

    /// Hand the record of the session `incarnation`, whose release ended
    /// `end` with `report`, to the buffer; never waits. A full buffer drops
    /// it, counted.
    pub(crate) fn record(&self, incarnation: &str, end: SessionEnd, report: SessionReport) {
        let record = MediaRecord {
            incarnation: incarnation.to_owned(),
            pair: self.pair.clone(),
            at: self.clock.now_ms(),
            end,
            caller: report.caller,
            callee: report.callee,
        };
        self.tally.pending.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(record).is_err() {
            release_one(&self.tally);
            self.tally.dropped(&self.tally.dropped_full, "the record buffer is full");
        }
    }

    /// What the buffer counted so far.
    pub(crate) fn counts(&self) -> RecordCounts {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        RecordCounts {
            written: read(&self.tally.written),
            dropped_full: read(&self.tally.dropped_full),
            dropped_refused: read(&self.tally.dropped_refused),
            restarts: read(&self.tally.restarts),
        }
    }

    /// Wait until every record handed is written or dropped, or until
    /// `deadline`, where what is left is said at warn and left to the task.
    pub(crate) async fn settle(&self, deadline: Instant) {
        loop {
            let settled = self.tally.settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            let left = self.tally.pending.load(Ordering::Relaxed);
            if left == 0 {
                return;
            }
            tokio::select! {
                () = settled => {}
                () = tokio::time::sleep_until(deadline) => {
                    tracing::warn!(left, "media records not yet written at the exit's bound");
                    return;
                }
            }
        }
    }
}

/// One handed record of `tally` no longer pending: the settle is woken once
/// none is.
fn release_one(tally: &Tally) {
    if tally.pending.fetch_sub(1, Ordering::Relaxed) == 1 {
        tally.settled.notify_waiters();
    }
}

/// A record taken from the buffer: counted dropped as refused unless its
/// write counted it, should the write panic.
struct InHand<'a> {
    tally: &'a Tally,
    counted: bool,
}

impl InHand<'_> {
    fn written(&mut self) {
        self.tally.written.fetch_add(1, Ordering::Relaxed);
        self.counted = true;
    }

    fn refused(&mut self, why: &RecordRefused) {
        self.tally.dropped(&self.tally.dropped_refused, &why.0);
        self.counted = true;
    }
}

impl Drop for InHand<'_> {
    fn drop(&mut self) {
        if !self.counted {
            self.tally.dropped(&self.tally.dropped_refused, "the sink's write panicked");
        }
        release_one(self.tally);
    }
}

/// Write each record of `rx` to `sink`, until every sender is gone.
async fn drained(
    rx: Arc<Mutex<mpsc::Receiver<MediaRecord>>>,
    sink: Arc<dyn MediaRecordSink>,
    tally: Arc<Tally>,
) {
    let mut rx = rx.lock().await;
    while let Some(record) = rx.recv().await {
        let mut in_hand = InHand { tally: &tally, counted: false };
        match sink.write(&record).await {
            Ok(()) => in_hand.written(),
            Err(why) => in_hand.refused(&why),
        }
    }
}

#[cfg(test)]
mod tests;
