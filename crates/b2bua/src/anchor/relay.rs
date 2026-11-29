//! The media relay a host gives a worker ([`MediaRelay`]), its bounds
//! ([`RelayBounds`]), and the worker's hold on it ([`WorkerRelay`]): the
//! commands its calls hand over go through the worker's command queue
//! (`queue`), and its openings through their own bound and breaker
//! (`opening`).

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;

use super::breaker::OpenBreaker;
use super::queue::{CommandQueue, RelayCounts};
use super::{AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, NoticeAddress, Open};
use crate::limiter::release_queue::ReleaseFlush;
use crate::setup_budget::SetupBudget;

/// The media relay a host gives a worker: the port it drives, where the
/// relay sends the notices of the sessions this worker commands, and the
/// worker's bounds on it.
#[derive(Clone)]
pub struct MediaRelay {
    pub port: Arc<dyn AnchorPort>,
    pub notices: NoticeAddress,
    pub bounds: RelayBounds,
}

impl MediaRelay {
    /// The relay `port` drives, its notices sent to `notices`, under the
    /// default [`RelayBounds`].
    pub fn new(port: Arc<dyn AnchorPort>, notices: NoticeAddress) -> Self {
        Self { port, notices, bounds: RelayBounds::default() }
    }

    /// This relay under `bounds`.
    pub fn with_bounds(self, bounds: RelayBounds) -> Self {
        Self { bounds, ..self }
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
    /// still awaited counted as one, past which a new opening is refused.
    /// Default 10 000.
    pub queue_cap: usize,
    /// How long a queued command whose send failed is retried, counted
    /// from its name's oldest queued command, and how long an opening
    /// missed is awaited for its late answer. Default 30 s.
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
            retry: Duration::from_secs(30),
            send: Duration::from_secs(1),
        }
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
}

impl WorkerRelay {
    /// The worker's hold on `relay`, and the task sending its queued
    /// commands, which runs until it is aborted with the worker.
    pub(crate) fn start(relay: MediaRelay) -> (Self, JoinHandle<()>) {
        let queue = CommandQueue::new(relay.port.clone(), &relay.bounds);
        let task = observe::spawn_keeping_node(queue.clone().run());
        let breaker = OpenBreaker::new(relay.bounds.breaker_misses, relay.bounds.breaker_open);
        let worker =
            Self { port: relay.port, notices: relay.notices, bounds: relay.bounds, queue, breaker };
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
    ) -> Result<AnchorGrant, AnchorRefused> {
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

    /// The commands a flush still has to send: none once stopped.
    pub(crate) fn unsent(&self) -> usize {
        self.queue.unsent()
    }

    /// What the worker's command queue counted so far.
    pub(crate) fn counts(&self) -> RelayCounts {
        self.queue.counts()
    }

    /// The worker crashed: its queued commands are lost as they stand, and
    /// every opening still awaited for its late answer is dropped.
    pub(crate) fn stop(&self) {
        self.queue.stop();
    }
}
