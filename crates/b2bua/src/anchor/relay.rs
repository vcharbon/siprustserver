//! The media relay a host gives a worker ([`MediaRelay`]), its bounds
//! ([`RelayBounds`]), and the worker's hold on it ([`WorkerRelay`]): the
//! commands its calls hand over go through the worker's command queue
//! (`queue`), and its openings through the queue's admission, their own
//! bound and the breaker (`opening`).

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use sip_clock::Clock;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;

use super::breaker::OpenBreaker;
use super::gone::{GoneOutcome, GoneSource};
use super::keys::Keys;
use super::notices::NoticeInbox;
use super::opening::OpenRefused;
use super::queue::{
    CommandQueue, GonePost, OpeningRefused, RelayBacklog, RelayCounts, BACKOFF_MAX,
};
use super::record::{MediaRecordSink, Recorder};
use super::{AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, NoticeAddress, Open};
use crate::limiter::release_queue::ReleaseFlush;
use crate::setup_budget::SetupBudget;

/// Why an opening of a secured side is refused on a relay that secures none.
pub(super) const UNSECURED: &str = "the relay does not secure media";
/// Why a grant is refused whose keys are not those its opening asked.
pub(super) const MISKEYED: &str = "the relay's grant does not key the session as asked";

/// The longest a planned exit's flush that gave commands up waits past its
/// bound for the media records of those give-ups: 100 ms.
pub const GIVEN_UP_RECORDS: Duration = Duration::from_millis(100);

/// The media relay a host gives a worker: the port it drives, where the
/// relay sends the notices of the sessions this worker commands, the inbox
/// the host delivers those notices to, when it hears them, the sink of its
/// media records, when the host keeps them, and the worker's bounds on it,
/// valid ([`RelayBounds::validate`]).
pub struct MediaRelay {
    pub port: Arc<dyn AnchorPort>,
    pub notices: NoticeAddress,
    inbox: Option<NoticeInbox>,
    records: Option<RecordSink>,
    bounds: RelayBounds,
}

/// The sink of a worker's media records and the bound of its buffer.
type RecordSink = (Arc<dyn MediaRecordSink>, NonZeroUsize);

impl MediaRelay {
    /// The relay `port` drives, its notices sent to `notices`, under the
    /// default [`RelayBounds`]; no notice reaches the worker and no media
    /// record is written.
    pub fn new(port: Arc<dyn AnchorPort>, notices: NoticeAddress) -> Self {
        Self { port, notices, inbox: None, records: None, bounds: RelayBounds::default() }
    }

    /// This relay, the media record of each release the worker's command
    /// queue settles written to `sink` through a buffer of `bound` records
    /// ([`DEFAULT_RECORD_BOUND`](super::DEFAULT_RECORD_BOUND) where the host
    /// has no reason to state its own), off the call's path (`record`).
    pub fn with_records(self, sink: Arc<dyn MediaRecordSink>, bound: NonZeroUsize) -> Self {
        Self { records: Some((sink, bound)), ..self }
    }

    /// This relay under `bounds`; `Err` naming the bound out of range.
    pub fn with_bounds(self, bounds: RelayBounds) -> Result<Self, InvalidRelayBounds> {
        bounds.validate()?;
        Ok(Self { bounds, ..self })
    }

    /// This relay, the notices the host delivers through `inbox`'s sender
    /// ([`notice_channel`](super::notice_channel)) reaching the worker: each
    /// session gone ends the live call it names, resident on the worker, and
    /// each session told silent is released where no call owns it.
    pub fn with_notices(self, inbox: NoticeInbox) -> Self {
        Self { inbox: Some(inbox), ..self }
    }

    /// The worker's bounds on this relay.
    pub fn bounds(&self) -> RelayBounds {
        self.bounds
    }
}

/// A worker's bounds on its media relay, node values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayBounds {
    /// The longest a call's opening waits for the relay, within what its
    /// setup budget has left. Default 200 ms.
    pub open: Duration,
    /// The openings in a row found unanswered at `open` that open the
    /// breaker. Default 3.
    pub breaker_misses: u32,
    /// How long an open breaker refuses every opening at once. Default 5 s.
    pub breaker_open: Duration,
    /// The session names the command queue holds, an opening missed and
    /// still awaited counted as one, past which a new opening is refused:
    /// the queue's memory bound. Default 10 000.
    pub queue_cap: usize,
    /// The commands sent at once, each of its own name. Default 16.
    pub in_flight: usize,
    /// The commands waiting to be sent, past which a new opening is
    /// refused. Below `queue_cap`. Default 500.
    pub admit_pending: usize,
    /// How long a command that could be sent may have waited for a place
    /// in the pool, from its hand-over or the end of its own name's
    /// backoff, before a new opening is refused. Default 200 ms.
    pub admit_wait: Duration,
    /// A command is given up at a failed send of its own once its hand-over
    /// and the first of its name's failed sends in a row are this long ago,
    /// and at any failed send once its hand-over and the relay's last answer
    /// are this long ago; an opening missed is awaited this long for its
    /// late answer. Default 30 s.
    pub retry: Duration,
    /// The longest one command's send is awaited; past it the send failed.
    /// Default 1 s.
    pub send: Duration,
}

impl Default for RelayBounds {
    fn default() -> Self {
        Self {
            open: Duration::from_millis(200),
            breaker_misses: 3,
            breaker_open: Duration::from_secs(5),
            queue_cap: 10_000,
            in_flight: 16,
            admit_pending: 500,
            admit_wait: Duration::from_millis(200),
            retry: Duration::from_secs(30),
            send: Duration::from_secs(1),
        }
    }
}

/// A [`RelayBounds`] refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidRelayBounds {
    #[error("the relay bound `{0}` is zero")]
    Zero(&'static str),
    #[error(
        "the relay bound `admit_pending` ({admit_pending}) is not below `queue_cap` ({queue_cap})"
    )]
    AdmitPastCap { admit_pending: usize, queue_cap: usize },
}

impl RelayBounds {
    /// `Err` naming the first bound out of range: a zero `open`, `send`,
    /// `retry`, `admit_wait`, `queue_cap`, `in_flight`, `admit_pending` or
    /// `breaker_misses`, or an `admit_pending` not below `queue_cap`.
    pub fn validate(&self) -> Result<(), InvalidRelayBounds> {
        let durations = [
            ("open", self.open),
            ("send", self.send),
            ("retry", self.retry),
            ("admit_wait", self.admit_wait),
        ];
        let counts = [
            ("queue_cap", self.queue_cap),
            ("in_flight", self.in_flight),
            ("admit_pending", self.admit_pending),
            ("breaker_misses", self.breaker_misses as usize),
        ];
        let zero = durations.iter().find(|(_, d)| d.is_zero()).map(|(field, _)| *field);
        let zero = zero.or_else(|| counts.iter().find(|(_, n)| *n == 0).map(|(field, _)| *field));
        if let Some(field) = zero {
            return Err(InvalidRelayBounds::Zero(field));
        }
        if self.admit_pending >= self.queue_cap {
            let (admit_pending, queue_cap) = (self.admit_pending, self.queue_cap);
            return Err(InvalidRelayBounds::AdmitPastCap { admit_pending, queue_cap });
        }
        Ok(())
    }

    /// The give-up horizon: the longest from a command's first send to the
    /// end of the wait for its last, while no send of its name is answered
    /// and the pool has a place whenever it may send. Its first send fails
    /// at `send`, then come `retry`, the longest backoff and its last send's
    /// own `send`: a port that holds what it needs of a command this long
    /// from its first send holds it through every retry of it.
    pub fn give_up_horizon(&self) -> Duration {
        let sends = self.send.saturating_mul(2);
        sends.saturating_add(self.retry).saturating_add(BACKOFF_MAX)
    }
}

/// A worker's media relay: its port, its command queue and the breaker on
/// its openings.
pub(crate) struct WorkerRelay {
    port: Arc<dyn AnchorPort>,
    notices: NoticeAddress,
    bounds: RelayBounds,
    queue: Arc<CommandQueue>,
    breaker: OpenBreaker,
    notices_dropped: Arc<AtomicU64>,
    keys: Option<Arc<Keys>>,
}

impl WorkerRelay {
    /// The worker's hold on `relay`, and the task sending its queued
    /// commands, draining its notice inbox and writing its media records,
    /// stamped on `clock`, which runs until it is aborted with the worker.
    /// Each session its queue finds gone, and each one a notice names,
    /// re-enters the worker's calls on `reentry`.
    pub(crate) fn start(
        relay: MediaRelay,
        reentry: UnboundedSender<CallEvent>,
        clock: Clock,
    ) -> (Self, JoinHandle<()>) {
        let post: GonePost = Box::new(move |event| {
            let _ = reentry.send(event);
        });
        let MediaRelay { port, notices, inbox, records, bounds } = relay;
        let (recorder, writer) = match records {
            Some((sink, bound)) => {
                let (recorder, writer) = Recorder::start(sink, bound, port.pair(), clock);
                (Some(recorder), Some(writer))
            }
            None => (None, None),
        };
        let queue = CommandQueue::recording(port.clone(), &bounds, post, recorder);
        let notices_dropped = inbox.as_ref().map_or_else(Arc::default, NoticeInbox::dropped);
        let dispatcher = queue.clone().run();
        let drain = inbox.map(|inbox| inbox.drain_into(queue.clone()));
        let task = observe::spawn_keeping_node(async move {
            let drain = async move {
                if let Some(drain) = drain {
                    drain.await;
                }
            };
            let writer = async move {
                if let Some(writer) = writer {
                    writer.await;
                }
            };
            tokio::join!(dispatcher, drain, writer);
        });
        let breaker = OpenBreaker::new(bounds.breaker_misses, bounds.breaker_open);
        let worker = Self { port, notices, bounds, queue, breaker, notices_dropped, keys: None };
        (worker, task)
    }

    /// This hold, the keys of the worker's messages sealed in `keys` where
    /// its relay secures media.
    pub(crate) fn with_keys(self, keys: Option<Arc<Keys>>) -> Self {
        Self { keys, ..self }
    }

    /// The table of the worker's keys, where its relay secures media.
    pub(crate) fn keys(&self) -> Option<&Arc<Keys>> {
        self.keys.as_ref()
    }

    /// The port the worker drives its relay through.
    pub(super) fn port(&self) -> &Arc<dyn AnchorPort> {
        &self.port
    }

    /// The worker's bounds on its relay.
    pub(super) fn bounds(&self) -> &RelayBounds {
        &self.bounds
    }

    /// The worker's command queue.
    pub(crate) fn queue(&self) -> &Arc<CommandQueue> {
        &self.queue
    }

    /// The breaker on what a call awaits of the relay.
    pub(super) fn breaker(&self) -> &OpenBreaker {
        &self.breaker
    }

    /// The name of the relay pair the worker's port drives.
    pub(crate) fn pair(&self) -> &str {
        self.port.pair()
    }

    /// Open the session `open` names, within `budget` (`opening`). A secured
    /// side is refused before the relay is asked where the relay secures no
    /// media, and once it answered where its keys are not those asked
    /// ([`Open::keyed_by`]).
    pub(crate) async fn open(
        &self,
        open: Open,
        budget: SetupBudget,
    ) -> Result<AnchorGrant, OpenRefused> {
        if self.keys.is_none() && open.is_secured() {
            self.queue.refused(OpeningRefused::ByRelay);
            return Err(OpenRefused::unasked(UNSECURED));
        }
        let asked = open.clone();
        let (port, queue, bound) = (&self.port, &self.queue, self.bounds.open);
        let grant = super::opening::open(port, queue, &self.breaker, bound, open, budget).await?;
        if asked.keyed_by(&grant.keys) {
            Ok(grant)
        } else {
            self.queue.refused(OpeningRefused::ByRelay);
            Err(OpenRefused::asked(AnchorRefused(MISKEYED.to_string())))
        }
    }

    /// Queue `command`, a far address stating this worker's notice address
    /// and the keys its side speaks under, a release forgetting the session's keys; never waits for the
    /// relay.
    pub(crate) fn hand_over(&self, mut command: AnchorCommand) {
        if let AnchorCommand::Far(far) = &mut command {
            far.notices = Some(self.notices.clone());
            if let Some(keys) = &self.keys {
                keys.put_in(far);
            }
        }
        if let (AnchorCommand::Release(release), Some(keys)) = (&command, &self.keys) {
            keys.forget(&release.session);
        }
        self.queue.push(command);
    }

    /// A planned exit's last send of the queued commands
    /// (`CommandQueue::flush`), then, within the same bound, the writing of
    /// the media records their answers and give-ups left; a flush that gave
    /// a command up waits [`GIVEN_UP_RECORDS`] more at most for those
    /// records. What is unwritten then is counted dropped at the exit.
    pub(crate) async fn flush(&self, within: Duration) -> ReleaseFlush {
        let deadline = sip_clock::deadline::after(tokio::time::Instant::now(), within);
        let flush = self.queue.flush(within).await;
        let records_by = match flush.given_up {
            0 => deadline,
            _ => deadline.max(tokio::time::Instant::now() + GIVEN_UP_RECORDS),
        };
        self.queue.settle_records(records_by).await;
        flush
    }

    /// What a flush still waits for: none once stopped.
    pub(crate) fn unsent(&self) -> usize {
        self.queue.unsent()
    }

    /// What the worker's command queue, its notice inbox, its record buffer
    /// and its keys counted so far.
    pub(crate) fn counts(&self) -> RelayCounts {
        let notices_dropped = self.notices_dropped.load(Ordering::Relaxed);
        let keys_stopped = self.keys.as_ref().map_or(0, |keys| keys.stopped());
        RelayCounts { notices_dropped, keys_stopped, ..self.queue.counts() }
    }

    /// The restarts [`counts`](Self::counts) states, read past the worker's own
    /// life.
    pub(crate) fn restarts(&self) -> Arc<AtomicU64> {
        self.queue.restarts()
    }

    /// A session found gone, learnt from `source`, came to `outcome` at the
    /// router's gate.
    pub(crate) fn count_gone(&self, source: GoneSource, outcome: GoneOutcome) {
        self.queue.count_gone(source, outcome);
    }

    /// What the worker's command queue holds now.
    pub(crate) fn backlog(&self) -> RelayBacklog {
        self.queue.backlog()
    }

    /// The worker crashed: its queued commands are lost as they stand, every
    /// opening still awaited for its late answer is dropped, and its keys are
    /// forgotten.
    pub(crate) fn stop(&self) {
        if let Some(keys) = &self.keys {
            keys.clear();
        }
        self.queue.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_bounds_are_valid() {
        assert_eq!(RelayBounds::default().validate(), Ok(()));
    }

    #[test]
    fn a_zero_bound_or_an_admission_past_the_cap_is_refused_by_name() {
        let zero_send = RelayBounds { send: Duration::ZERO, ..RelayBounds::default() };
        let port = Arc::new(crate::router::test_relay::Relay::default());
        let refused = MediaRelay::new(port, NoticeAddress::new("w0")).with_bounds(zero_send).err();
        assert_eq!(refused, Some(InvalidRelayBounds::Zero("send")));
        assert_eq!(refused.map(|e| e.to_string()), Some("the relay bound `send` is zero".into()));
        let no_pool = RelayBounds { in_flight: 0, ..RelayBounds::default() };
        assert_eq!(no_pool.validate(), Err(InvalidRelayBounds::Zero("in_flight")));
        let past = RelayBounds { admit_pending: 10_000, ..RelayBounds::default() };
        let why = InvalidRelayBounds::AdmitPastCap { admit_pending: 10_000, queue_cap: 10_000 };
        assert_eq!(past.validate(), Err(why));
    }

    /// A sink that holds each write for `hold`, or for ever when `None`,
    /// then keeps the record's session.
    struct Holding {
        hold: Option<Duration>,
        written: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl MediaRecordSink for Holding {
        async fn write(
            &self,
            record: &super::super::MediaRecord,
        ) -> Result<(), super::super::RecordRefused> {
            match self.hold {
                Some(hold) => tokio::time::sleep(hold).await,
                None => std::future::pending().await,
            }
            self.written.lock().unwrap().push(record.incarnation.clone());
            Ok(())
        }
    }

    use super::super::{AnchorRefused, Answer, Probe, Unreachable};

    /// A relay that never answers a send.
    struct Silent;

    #[async_trait::async_trait]
    impl AnchorPort for Silent {
        fn pair(&self) -> &str {
            "pair-a"
        }

        async fn open(&self, _: &Open) -> Result<AnchorGrant, AnchorRefused> {
            Err(AnchorRefused("no opening in these tests".to_string()))
        }

        async fn send(&self, _: &AnchorCommand) -> Result<Answer, Unreachable> {
            std::future::pending().await
        }

        async fn list(&self) -> Result<std::collections::BTreeSet<String>, Unreachable> {
            Ok(std::collections::BTreeSet::new())
        }

        async fn probe(&self) -> Result<Probe, Unreachable> {
            Ok(Probe::default())
        }
    }

    /// Every release `worker` counted handed one record, counted written or
    /// dropped by its reason.
    fn every_release_recorded(worker: &WorkerRelay) {
        let counts = worker.counts();
        assert_eq!(counts.records(), counts.releases(), "one record a release: {counts:#?}");
    }

    /// The worker's hold on the test relay, its records written to a sink
    /// holding each write for `hold`, one release handed over.
    fn released(hold: Option<Duration>) -> (WorkerRelay, Arc<Holding>, JoinHandle<()>) {
        released_on(Arc::new(crate::router::test_relay::Relay::default()), hold)
    }

    /// [`released`] on the relay `port`.
    fn released_on(
        port: Arc<dyn AnchorPort>,
        hold: Option<Duration>,
    ) -> (WorkerRelay, Arc<Holding>, JoinHandle<()>) {
        let sink = Arc::new(Holding { hold, written: std::sync::Mutex::default() });
        let relay = MediaRelay::new(port, NoticeAddress::new("w0"))
            .with_records(sink.clone(), super::super::DEFAULT_RECORD_BOUND);
        let (reentry, _) = tokio::sync::mpsc::unbounded_channel();
        let (worker, task) = WorkerRelay::start(relay, reentry, Clock::test_at(0));
        worker.hand_over(AnchorCommand::Release(super::super::Release::new("w0|c@h|t#k1")));
        (worker, sink, task)
    }

    /// A planned exit's flush returns once the record its release left is
    /// written: the sink's write is part of the exit's wait.
    #[tokio::test(start_paused = true)]
    async fn a_flush_returns_once_the_records_of_its_releases_are_written() {
        let (worker, sink, task) = released(Some(Duration::from_millis(700)));
        let start = tokio::time::Instant::now();
        worker.flush(Duration::from_secs(3)).await;
        assert_eq!(start.elapsed(), Duration::from_millis(700), "the record's write");
        assert_eq!(*sink.written.lock().unwrap(), ["w0|c@h|t#k1"]);
        every_release_recorded(&worker);
        task.abort();
    }

    /// A sink that never writes holds a planned exit's flush to its bound,
    /// and no longer; the record it holds is counted dropped at the exit.
    #[tokio::test(start_paused = true)]
    async fn a_flush_waits_for_a_sink_that_never_writes_up_to_its_bound() {
        let (worker, sink, task) = released(None);
        let start = tokio::time::Instant::now();
        worker.flush(Duration::from_secs(3)).await;
        assert_eq!(start.elapsed(), Duration::from_secs(3), "the flush's bound");
        assert!(sink.written.lock().unwrap().is_empty());
        assert_eq!(worker.counts().records_dropped_exit, 1);
        every_release_recorded(&worker);
        task.abort();
    }

    /// A flush that reaches its bound gives up the release the relay never
    /// answered: its record, given up, is written when the flush returns,
    /// on a sink that writes.
    #[tokio::test(start_paused = true)]
    async fn the_record_of_a_release_a_flush_gives_up_is_written_when_it_returns() {
        let (worker, sink, task) = released_on(Arc::new(Silent), Some(Duration::ZERO));
        let start = tokio::time::Instant::now();
        let flush = worker.flush(Duration::from_secs(1)).await;
        assert_eq!((flush.given_up, start.elapsed()), (1, Duration::from_secs(1)));
        assert_eq!(*sink.written.lock().unwrap(), ["w0|c@h|t#k1"], "written by the return");
        every_release_recorded(&worker);
        task.abort();
    }
}
