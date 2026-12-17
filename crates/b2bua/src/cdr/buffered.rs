//! Buffered CDR writer. `write` enqueues
//! non-blocking (drop-on-overload, counted; the call is copied only once the
//! queue holds a slot for it); a drainer task performs the inner write, on the
//! runtime the buffer is spawned on: a thread of its own in a worker, so a
//! sink that blocks holds that thread alone. `queue_max == 0` is passthrough
//! (the inner writer is called inline), the mode fake-clock tests use.
//!
//! `close` is the exit barrier: the drainer closes the queue (a later `write`
//! is a counted drop), writes what is queued until the deadline, gives up and
//! counts the rest, then closes the inner writer within the same deadline. A
//! drainer that has not reported closed just past the first close's deadline
//! is left behind: the close counts every record still held dropped then,
//! and returns ([`unsettled`]).
//!
//! The queue, the close deadline and the closed signal outlive a drainer run,
//! so a panic in the drainer or in the sink it drives loses no queued record
//! and never ends the worker ([`drainer`]). The drainer is no task the worker
//! ends with: a sink that fails costs its records, counted, and the calls go
//! on.

mod drainer;
mod unsettled;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::runtime::Handle;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch, Mutex};
use tokio::time::{timeout_at, Instant};

use call::Call;

use super::{CdrDrop, CdrRecord, CdrWriter, LineRate};
use crate::metrics::B2buaMetrics;
use drainer::Drainer;
use unsettled::Unsettled;

/// One queued record: the call, its termination stamp and when it was
/// queued.
type Queued = (Call, i64, Instant);

#[derive(Clone)]
pub struct BufferedCdrWriter {
    inner: Arc<dyn CdrWriter>,
    tx: Option<mpsc::Sender<Queued>>,
    /// The close deadline the drainer reads; `None` while it serves.
    close_by: Arc<watch::Sender<Option<Instant>>>,
    /// Turns `true` once the drainer has emptied its queue and closed `inner`.
    closed: watch::Receiver<bool>,
    dropped: Dropped,
    /// The records queued or being written, which a close past its deadline
    /// abandons.
    unsettled: Arc<Unsettled>,
    /// The drainer's supervisor, while buffering: it ends once a run returns,
    /// after a close or once every writer is gone, never on a panic.
    drainer: Option<tokio::task::AbortHandle>,
}

/// The records this buffer dropped: counted locally for `dropped_total()` and
/// in the shared registry's `b2bua_cdr_dropped_total`, by reason.
#[derive(Clone)]
struct Dropped {
    count: Arc<AtomicU64>,
    metrics: B2buaMetrics,
}

impl Dropped {
    /// One record the buffer dropped before the inner sink took it.
    fn one(&self, why: CdrDrop) {
        self.local();
        self.metrics.bump_cdr_dropped(why);
    }

    /// One record counted for `dropped_total()` alone: the inner sink counts
    /// it in the registry ([`CdrWriter::dropped`]).
    fn local(&self) {
        self.count.fetch_add(1, Ordering::Relaxed);
    }
}

impl BufferedCdrWriter {
    /// The deepest submit queue, in records: a thousand times the default
    /// depth, far below the channel's permit ceiling.
    pub const MAX_QUEUE: usize = 1_048_576;

    /// How long past the first close's deadline a drainer has to report
    /// closed before the close leaves it behind: a drainer that runs cuts its
    /// write and counts its queue at the deadline itself, each record through
    /// its own path, and reports closed at once.
    pub const LEFT_BEHIND_AFTER: Duration = Duration::from_millis(20);

    /// [`Self::spawn_on`] the runtime of the calling task.
    pub fn spawn(inner: Arc<dyn CdrWriter>, queue_max: usize, metrics: B2buaMetrics) -> Self {
        Self::spawn_on(&Handle::current(), inner, queue_max, metrics)
    }

    /// Wrap `inner` with a bounded submit queue and a drainer on `runtime`.
    /// `queue_max == 0` disables buffering (passthrough); a depth above
    /// [`Self::MAX_QUEUE`] is held to it. `metrics` is the shared registry
    /// the core exports; the buffer's drops are recorded into
    /// `b2bua_cdr_dropped_total`, the age of its oldest record into
    /// `b2bua_cdr_queue_oldest_age_ms`.
    pub fn spawn_on(
        runtime: &Handle,
        inner: Arc<dyn CdrWriter>,
        queue_max: usize,
        metrics: B2buaMetrics,
    ) -> Self {
        let (close_by, _) = watch::channel(None);
        let (closed_tx, closed) = watch::channel(false);
        let mut writer = Self {
            inner,
            tx: None,
            close_by: Arc::new(close_by),
            closed,
            dropped: Dropped { count: Arc::new(AtomicU64::new(0)), metrics },
            unsettled: Arc::default(),
            drainer: None,
        };
        if queue_max > 0 {
            #[expect(clippy::disallowed_methods, reason = "the depth is in 1..=MAX_QUEUE here")]
            let (tx, rx) = mpsc::channel::<Queued>(queue_max.min(Self::MAX_QUEUE));
            writer.tx = Some(tx);
            let drainer = Drainer {
                inner: writer.inner.clone(),
                dropped: writer.dropped.clone(),
                unsettled: writer.unsettled.clone(),
                queue: Arc::new(Mutex::new(rx)),
                close_by: writer.close_by.clone(),
                closed: Arc::new(closed_tx),
                write_panics: Arc::new(LineRate::new()),
            };
            let task = runtime.spawn(observe::keep_node(drainer.supervise()));
            writer.drainer = Some(task.abort_handle());
        }
        writer
    }

    /// Records dropped: a full queue, a write after the close, a record the
    /// close gave up, or one whose write panicked.
    pub fn dropped_total(&self) -> u64 {
        self.dropped.count.load(Ordering::Relaxed)
    }

    /// The drainer's supervisor, while buffering: it ends after a close or
    /// once every writer is gone, never on a panic.
    pub fn drainer(&self) -> Option<tokio::task::AbortHandle> {
        self.drainer.clone()
    }

    /// Counts every record still held dropped, the drainer left behind.
    fn abandon(&self) {
        for _ in 0..self.unsettled.abandon() {
            self.dropped.one(CdrDrop::CloseDeadline);
        }
        self.dropped.metrics.cdr_oldest_queued(None);
    }
}

#[async_trait]
impl CdrWriter for BufferedCdrWriter {
    async fn write(&self, call: &Call, terminated_at: i64) {
        let Some(tx) = &self.tx else {
            return self.inner.write(call, terminated_at).await;
        };
        match tx.try_reserve() {
            Ok(slot) if self.unsettled.hold() => {
                let now = Instant::now();
                self.dropped.metrics.cdr_queued_into_empty(now);
                slot.send((call.clone(), terminated_at, now));
            }
            Ok(_) | Err(TrySendError::Closed(())) => self.dropped.one(CdrDrop::Closed),
            Err(TrySendError::Full(())) => self.dropped.one(CdrDrop::BufferFull),
        }
    }

    async fn read_all(&self) -> Vec<CdrRecord> {
        self.inner.read_all().await
    }

    /// Closing once a close stated its deadline, or as the inner sink when
    /// unbuffered.
    fn closing(&self) -> bool {
        match self.tx {
            None => self.inner.closing(),
            Some(_) => self.close_by.borrow().is_some(),
        }
    }

    /// Waits for the drainer to report closed, which a drainer that runs does
    /// by the first close's deadline. One that has not reported closed
    /// [`Self::LEFT_BEHIND_AFTER`] past that deadline is left behind: the
    /// records still held, a write still running included, are counted
    /// dropped then, and a write that returns after that is its sink's to
    /// count. A later close waits within its own deadline too.
    async fn close(&self, deadline: Instant) {
        if self.tx.is_none() {
            return self.inner.close(deadline).await;
        }
        self.close_by.send_if_modified(|by| {
            let first = by.is_none();
            if first {
                *by = Some(deadline);
            }
            first
        });
        let first_deadline = (*self.close_by.borrow()).unwrap_or(deadline);
        let left_behind_at = first_deadline + Self::LEFT_BEHIND_AFTER;
        let until = if deadline < first_deadline { deadline } else { left_behind_at };
        let mut closed = self.closed.clone();
        let drained = closed.wait_for(|closed| *closed);
        if timeout_at(until, drained).await.is_err() && Instant::now() >= left_behind_at {
            self.abandon();
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod panic_tests;
