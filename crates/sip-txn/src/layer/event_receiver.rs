//! [`TransactionEvents`]: the consumer's end of the layer's output. Each event
//! it takes from the bounded queue is counted out of the queue's entry stamps
//! ([`EventAges`]), so the age of the oldest event still waiting is read at any
//! instant ([`TransactionMetrics::event_queue_delay`](crate::TransactionMetrics::event_queue_delay));
//! a layer that runs the keepalive lane or the unattributed lane
//! ([`TransactionConfig`](crate::TransactionConfig)) hands each receiver over
//! once ([`TransactionEvents::take_keepalive_lane`],
//! [`TransactionEvents::take_unattributed_lane`]). Neither lane is stamped.

use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;

use super::event_age::EventAges;
use super::handled::Output;
use super::stream_gate::Queued;
use crate::event::TransactionEvent;

/// The receiving end of one lane. Taking an event gives its place back to the
/// connection it came on.
pub struct LaneEvents {
    events: mpsc::Receiver<Queued>,
    lane: Output,
    ages: Arc<EventAges>,
}

impl LaneEvents {
    /// The next event of the lane; `None` once the layer is gone and the lane is
    /// drained.
    pub async fn recv(&mut self) -> Option<TransactionEvent> {
        self.ages.handled.asks_for_more();
        let Queued { event, .. } = self.events.recv().await?;
        self.ages.handled.taken(self.lane);
        Some(event)
    }

    /// The next event of the lane if one is there now.
    pub fn try_recv(&mut self) -> Result<TransactionEvent, TryRecvError> {
        self.ages.handled.asks_for_more();
        let Queued { event, .. } = self.events.try_recv()?;
        self.ages.handled.taken(self.lane);
        Ok(event)
    }
}

/// The receiving end of the layer's event queue, and of its lanes until
/// taken.
pub struct TransactionEvents {
    events: mpsc::Receiver<Queued>,
    keepalive: Option<LaneEvents>,
    unattributed: Option<LaneEvents>,
    ages: Arc<EventAges>,
}

impl TransactionEvents {
    pub(crate) fn new(
        events: mpsc::Receiver<Queued>,
        (keepalive, unattributed): (Option<mpsc::Receiver<Queued>>, Option<mpsc::Receiver<Queued>>),
        ages: Arc<EventAges>,
    ) -> Self {
        let on = |lane, events| LaneEvents { events, lane, ages: ages.clone() };
        let keepalive = keepalive.map(|events| on(Output::Keepalive, events));
        let unattributed = unattributed.map(|events| on(Output::Unattributed, events));
        Self { events, keepalive, unattributed, ages }
    }

    /// The next event of the queue; `None` once the layer is gone and the
    /// queue is drained.
    pub async fn recv(&mut self) -> Option<TransactionEvent> {
        self.ages.handled.asks_for_more();
        let Queued { event, .. } = self.events.recv().await?;
        self.ages.taken();
        Some(event)
    }

    /// The next event of the queue if one is there now.
    pub fn try_recv(&mut self) -> Result<TransactionEvent, TryRecvError> {
        self.ages.handled.asks_for_more();
        let Queued { event, .. } = self.events.try_recv()?;
        self.ages.taken();
        Ok(event)
    }

    /// The keepalive lane's receiver, once: `None` when the layer runs no
    /// lane, or on a second call. A lane nobody takes fills and drops what
    /// reaches it.
    pub fn take_keepalive_lane(&mut self) -> Option<LaneEvents> {
        self.keepalive.take()
    }

    /// The unattributed lane's receiver, once: `None` when the layer runs no
    /// lane, or on a second call. A lane nobody takes fills and drops what
    /// reaches it.
    pub fn take_unattributed_lane(&mut self) -> Option<LaneEvents> {
        self.unattributed.take()
    }
}
