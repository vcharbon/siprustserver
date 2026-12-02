//! The media relay a host gives a worker ([`MediaRelay`]), its bounds
//! ([`RelayBounds`]), and the worker's hold on it ([`WorkerRelay`]): the
//! commands its calls hand over go through the worker's command queue
//! (`queue`), and its openings through the queue's admission, their own
//! bound and the breaker (`opening`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;

use super::breaker::OpenBreaker;
use super::gone::{GoneOutcome, GoneSource};
use super::notices::NoticeInbox;
use super::opening::OpenRefused;
use super::queue::{CommandQueue, GonePost, RelayBacklog, RelayCounts, BACKOFF_MAX};
use super::{AnchorCommand, AnchorGrant, AnchorPort, NoticeAddress, Open};
use crate::limiter::release_queue::ReleaseFlush;
use crate::setup_budget::SetupBudget;

/// The media relay a host gives a worker: the port it drives, where the
/// relay sends the notices of the sessions this worker commands, the inbox
/// the host delivers those notices to, when it hears them, and the worker's
/// bounds on it, valid ([`RelayBounds::validate`]).
pub struct MediaRelay {
    pub port: Arc<dyn AnchorPort>,
    pub notices: NoticeAddress,
    inbox: Option<NoticeInbox>,
    bounds: RelayBounds,
}

impl MediaRelay {
    /// The relay `port` drives, its notices sent to `notices`, under the
    /// default [`RelayBounds`]; no notice reaches the worker.
    pub fn new(port: Arc<dyn AnchorPort>, notices: NoticeAddress) -> Self {
        Self { port, notices, inbox: None, bounds: RelayBounds::default() }
    }

    /// This relay under `bounds`; `Err` naming the bound out of range.
    pub fn with_bounds(self, bounds: RelayBounds) -> Result<Self, InvalidRelayBounds> {
        bounds.validate()?;
        Ok(Self { bounds, ..self })
    }

    /// This relay, the notices the host delivers through `inbox`'s sender
    /// ([`notice_channel`](super::notice_channel)) reaching the worker: each
    /// session gone ends the live call it names, resident on the worker.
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
}

impl WorkerRelay {
    /// The worker's hold on `relay`, and the task sending its queued
    /// commands and draining its notice inbox, which runs until it is
    /// aborted with the worker. Each session its queue finds gone, and each
    /// one a notice names, re-enters the worker's calls on `reentry`.
    pub(crate) fn start(
        relay: MediaRelay,
        reentry: UnboundedSender<CallEvent>,
    ) -> (Self, JoinHandle<()>) {
        let post: GonePost = Box::new(move |event| {
            let _ = reentry.send(event);
        });
        let MediaRelay { port, notices, inbox, bounds } = relay;
        let queue = CommandQueue::new(port.clone(), &bounds, post);
        let notices_dropped = inbox.as_ref().map_or_else(Arc::default, NoticeInbox::dropped);
        let dispatcher = queue.clone().run();
        let task = match inbox {
            Some(inbox) => {
                let drain = inbox.drain_into(queue.clone());
                observe::spawn_keeping_node(async move {
                    tokio::join!(dispatcher, drain);
                })
            }
            None => observe::spawn_keeping_node(dispatcher),
        };
        let breaker = OpenBreaker::new(bounds.breaker_misses, bounds.breaker_open);
        let worker = Self { port, notices, bounds, queue, breaker, notices_dropped };
        (worker, task)
    }

    /// The name of the relay pair the worker's port drives.
    pub(crate) fn pair(&self) -> &str {
        self.port.pair()
    }

    /// Open the session `open` names, within `budget` (`opening`).
    pub(crate) async fn open(
        &self,
        open: Open,
        budget: SetupBudget,
    ) -> Result<AnchorGrant, OpenRefused> {
        super::opening::open(&self.port, &self.queue, &self.breaker, self.bounds.open, open, budget)
            .await
    }

    /// Queue `command`, a far address stating this worker's notice
    /// address; never waits for the relay.
    pub(crate) fn hand_over(&self, mut command: AnchorCommand) {
        if let AnchorCommand::Far(far) = &mut command {
            far.notices = Some(self.notices.clone());
        }
        self.queue.push(command);
    }

    /// A planned exit's last send of the queued commands
    /// (`CommandQueue::flush`).
    pub(crate) async fn flush(&self, within: Duration) -> ReleaseFlush {
        self.queue.flush(within).await
    }

    /// What a flush still waits for: none once stopped.
    pub(crate) fn unsent(&self) -> usize {
        self.queue.unsent()
    }

    /// What the worker's command queue and its notice inbox counted so far.
    pub(crate) fn counts(&self) -> RelayCounts {
        let notices_dropped = self.notices_dropped.load(Ordering::Relaxed);
        RelayCounts { notices_dropped, ..self.queue.counts() }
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

    /// The worker crashed: its queued commands are lost as they stand, and
    /// every opening still awaited for its late answer is dropped.
    pub(crate) fn stop(&self) {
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
}
