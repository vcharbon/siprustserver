//! The media record ([`MediaRecord`]): what a relay session carried and how
//! its release ended, one for each release the worker's command queue
//! settles, answered or given up. The record is written off the call's path:
//! the queue hands it to a bounded buffer and never waits, and a supervised
//! task of the worker's writes the buffer to the sink the host gives with
//! its relay ([`MediaRelay::with_records`]). A full buffer drops the record,
//! and so does a sink that refuses it or panics, and a planned exit's bound
//! counts what is still unwritten dropped. Each release counted hands one
//! record, counted once, written or dropped by its reason
//! ([`RelayCounts::records`] equals [`RelayCounts::releases`] once the
//! buffer is empty), the first drop said at warn. A sink slower than the
//! releases costs records, never a call's teardown nor a command's send.
//!
//! Releases are not openings: a session the relay never granted still
//! leaves the record of the release its call owed, and a grant landing past
//! its bound a second record of the same incarnation. The worker dedupes
//! nothing (ADR-0055 §5): a consumer joins and dedupes on the incarnation,
//! as for the CDR.
//!
//! [`MediaRelay::with_records`]: super::MediaRelay::with_records
//! [`RelayCounts::records`]: super::RelayCounts::records
//! [`RelayCounts::releases`]: super::RelayCounts::releases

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
use super::{Release, SideMedia};
use crate::cdr::{LineRate, LINE_INTERVAL};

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
    /// When the call was first answered, in epoch milliseconds of its worker's
    /// clock; `None`: never, or not known, as of a release given up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered_at: Option<i64>,
    /// What the side facing the a-leg carried, as the relay reported it;
    /// `None` with no report of it.
    pub caller: Option<SideRecord>,
    /// What the side facing every dialled leg carried, as the relay
    /// reported it; `None` with no report of it.
    pub callee: Option<SideRecord>,
}

/// What one side carried and how its media stood, one object of the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SideRecord {
    #[serde(flatten)]
    pub report: SideReport,
    #[serde(flatten)]
    pub media: SideMedia,
}

/// How a session's release ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEnd {
    /// The relay released the session and reported what it carried.
    Released,
    /// The relay released the session and reported no side of it, or
    /// answered the release taken.
    Unreported,
    /// The relay held no session of that name: it let the session go on
    /// its own; an earlier send of this release reached it and that answer
    /// was lost; it refused the call's opening; or the call's release left
    /// before a grant landing past the opening's bound, whose own release
    /// then leaves a second record of the incarnation.
    NotHeld,
    /// The relay refused the release, and may still hold the session.
    Refused,
    /// No send of the release was answered within the retry bound, or a
    /// planned exit's flush gave it up, an opening still awaited for its
    /// late answer included: the relay's timeouts free the session.
    GivenUp,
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
    pub(crate) dropped_exit: u64,
    pub(crate) restarts: u64,
}

/// The bit of [`Tally::pending`] set once a planned exit's bound counted
/// the records left dropped.
const CLOSED: u64 = 1 << 63;

/// The counts and the backlog the buffer's two ends share. Each record
/// handed is counted once: written, dropped by its reason, or dropped at
/// the exit, whichever settles it first.
struct Tally {
    written: AtomicU64,
    dropped_full: AtomicU64,
    dropped_refused: AtomicU64,
    dropped_exit: AtomicU64,
    restarts: Arc<AtomicU64>,
    /// Records handed to the buffer and not yet counted, with [`CLOSED`]
    /// once the exit's bound passed.
    pending: AtomicU64,
    /// Woken each time `pending` reaches zero.
    settled: Notify,
    /// Set at the first drop: that one alone is said at warn.
    warned: AtomicBool,
    /// The rate of the writer's restart line.
    restart_lines: LineRate,
}

impl Tally {
    fn new() -> Self {
        Self {
            written: AtomicU64::new(0),
            dropped_full: AtomicU64::new(0),
            dropped_refused: AtomicU64::new(0),
            dropped_exit: AtomicU64::new(0),
            restarts: Arc::default(),
            pending: AtomicU64::new(0),
            settled: Notify::new(),
            warned: AtomicBool::new(false),
            restart_lines: LineRate::new(),
        }
    }

    /// One record handed: pending, or, past the exit's bound, counted
    /// dropped at the exit at once; whether it is pending.
    fn handed(&self) -> bool {
        let mut now = self.pending.load(Ordering::Acquire);
        loop {
            if now & CLOSED != 0 {
                self.dropped(&self.dropped_exit, "the exit's bound has passed");
                return false;
            }
            match self.pending.compare_exchange_weak(
                now,
                now + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(seen) => now = seen,
            }
        }
    }

    /// One pending record settled: whether its outcome is to be counted,
    /// not when the exit's bound already counted it. The settle is woken
    /// once none is pending.
    fn settle_one(&self) -> bool {
        let mut now = self.pending.load(Ordering::Acquire);
        loop {
            if now & CLOSED != 0 || now == 0 {
                return false;
            }
            match self.pending.compare_exchange_weak(
                now,
                now - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(seen) => now = seen,
            }
        }
        if now == 1 {
            self.settled.notify_waiters();
        }
        true
    }

    /// The exit's bound has passed: every record still pending is counted
    /// dropped at the exit, as is every record handed later; how many were
    /// pending.
    fn close(&self) -> u64 {
        let before = self.pending.fetch_or(CLOSED, Ordering::AcqRel);
        if before & CLOSED != 0 {
            return 0;
        }
        let left = before & !CLOSED;
        self.dropped_exit.fetch_add(left, Ordering::Relaxed);
        left
    }

    /// The writer panicked: counted, and said at most once a
    /// [`LINE_INTERVAL`].
    fn restarted(&self) {
        self.restarts.fetch_add(1, Ordering::Relaxed);
        if let Some(restarts) = self.restart_lines.counted() {
            tracing::error!(
                restarts,
                interval_ms = sip_clock::wall::millis_u64(LINE_INTERVAL),
                "the media record writer panicked and restarted since the last such line, each \
                 record in hand counted dropped; said at most once per interval"
            );
        }
    }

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
        let tally = Arc::new(Tally::new());
        let rx = Arc::new(Mutex::new(rx));
        let (writing, restarted) = (tally.clone(), tally.clone());
        let body = move || drained(rx.clone(), sink.clone(), writing.clone());
        let recover = move || restarted.restarted();
        let drain: RecordDrain = Box::pin(supervised(body, recover));
        (Self { tx, pair: pair.to_owned(), clock, tally }, drain)
    }

    /// Hand the record of `release`, which ended `end` with `report`, to the
    /// buffer; never waits. A full buffer drops
    /// it, counted, and so does a planned exit's bound once passed.
    pub(crate) fn record(&self, release: &Release, end: SessionEnd, report: SessionReport) {
        if !self.tally.handed() {
            return;
        }
        let side =
            |report: Option<SideReport>, media| report.map(|report| SideRecord { report, media });
        let record = MediaRecord {
            incarnation: release.session.clone(),
            pair: self.pair.clone(),
            at: self.clock.now_ms(),
            end,
            answered_at: release.answered_at,
            caller: side(report.caller, release.caller),
            callee: side(report.callee, release.callee),
        };
        if self.tx.try_send(record).is_err() && self.tally.settle_one() {
            self.tally.dropped(&self.tally.dropped_full, "the record buffer is full");
        }
    }

    /// The count of the writer's restarts, for the queue to count its own on.
    pub(crate) fn restarts(&self) -> Arc<AtomicU64> {
        self.tally.restarts.clone()
    }

    /// What the buffer counted so far.
    pub(crate) fn counts(&self) -> RecordCounts {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        RecordCounts {
            written: read(&self.tally.written),
            dropped_full: read(&self.tally.dropped_full),
            dropped_refused: read(&self.tally.dropped_refused),
            dropped_exit: read(&self.tally.dropped_exit),
            restarts: read(&self.tally.restarts),
        }
    }

    /// Wait until every record handed is written or dropped, or until a
    /// planned exit's `deadline`, where what is left is counted dropped at
    /// the exit, as is every record handed later, whatever the writer does
    /// with them.
    pub(crate) async fn settle(&self, deadline: Instant) {
        loop {
            let settled = self.tally.settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            let pending = self.tally.pending.load(Ordering::Acquire);
            if pending == 0 || pending & CLOSED != 0 {
                return;
            }
            tokio::select! {
                () = settled => {}
                () = tokio::time::sleep_until(deadline) => {
                    let left = self.tally.close();
                    tracing::warn!(left, "media records not written at the exit's bound, counted dropped");
                    return;
                }
            }
        }
    }
}

/// A record taken from the buffer: counted dropped as refused unless its
/// write settled it, should the write panic.
struct InHand<'a> {
    tally: &'a Tally,
    settled: bool,
}

impl InHand<'_> {
    fn written(&mut self) {
        self.settled = true;
        if self.tally.settle_one() {
            self.tally.written.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn refused(&mut self, why: &RecordRefused) {
        self.settled = true;
        if self.tally.settle_one() {
            self.tally.dropped(&self.tally.dropped_refused, &why.0);
        }
    }
}

impl Drop for InHand<'_> {
    fn drop(&mut self) {
        if !self.settled && self.tally.settle_one() {
            self.tally.dropped(&self.tally.dropped_refused, "the sink's write panicked");
        }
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
        let mut in_hand = InHand { tally: &tally, settled: false };
        match sink.write(&record).await {
            Ok(()) => in_hand.written(),
            Err(why) => in_hand.refused(&why),
        }
    }
}

#[cfg(test)]
mod tests;
