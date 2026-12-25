//! [`StreamGate`]: how much of the event queue the messages of connections may
//! hold. A datagram is taken whatever the queue holds, and its copies make up
//! for the event a full one drops. A message on a connection comes once, so it
//! is left where it is, its peer slowed by the transport, until the queue has
//! room for what it raises.

use std::sync::Arc;
use std::time::Duration;

use sip_net::stream::QueuePlace;
use sip_net::types::ConnectionId;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

use crate::event::TransactionEvent;

/// An event in the queue, with the place it holds when a connection's message
/// raised it: given back as the consumer takes the event.
pub(crate) struct Queued {
    pub event: TransactionEvent,
    pub _place: Option<OwnedSemaphorePermit>,
    /// The place of that message in its connection's own queue.
    pub _queued: QueuePlace,
}

impl Queued {
    /// `event` with no place to give back.
    pub(super) fn free(event: TransactionEvent) -> Self {
        Self { event, _place: None, _queued: QueuePlace::default() }
    }

    /// `event` for a lane: raised by the packet that came `on` a connection, it
    /// keeps that packet's place, so one connection never fills the lane.
    pub(super) fn on_lane(event: TransactionEvent, on: Option<&OnStream>) -> Self {
        let queued = on.map(|on| on.place.share()).unwrap_or_default();
        Self { event, _place: None, _queued: queued }
    }

    /// [`aside`](Self::aside) for an event that is never dropped: it takes its place
    /// among those of its sender whatever their number, so fewer others enter.
    pub(super) fn counted(event: TransactionEvent, on: Option<&OnStream>) -> Self {
        let queued = on.and_then(|on| on.place.set_aside(usize::MAX)).unwrap_or_default();
        Self { event, _place: None, _queued: queued }
    }

    /// `event` for a lane served after the work of calls, where a sender has
    /// `most` waiting: `None` past them.
    pub(super) fn aside(
        event: TransactionEvent,
        on: Option<&OnStream>,
        most: usize,
    ) -> Option<Self> {
        let place = |on: &OnStream| on.place.set_aside(most);
        let queued = on.map_or_else(|| Some(QueuePlace::default()), place)?;
        Some(Self { event, _place: None, _queued: queued })
    }
}

/// The connection the packet of a turn came on.
pub(super) struct OnStream {
    pub connection: Option<ConnectionId>,
    /// How long it had been behind.
    pub behind: Duration,
    /// The packet's place in its queue, kept by each event the packet raises:
    /// one connection's events are bounded as its messages are.
    pub place: QueuePlace,
}

/// The places of the events that connections raised.
pub(super) struct StreamGate {
    places: Arc<Semaphore>,
    /// The places free, or fewer, at which new calls are refused.
    crowded_at: usize,
}

impl StreamGate {
    /// `max` such events wait at most, one at least, and new calls are refused
    /// from `refuse` of them, three quarters unless stated.
    pub(super) fn new(max: usize, refuse: Option<usize>) -> Self {
        let max = max.clamp(1, Semaphore::MAX_PERMITS);
        let crowded_at = refuse.map_or(max / 4, |refuse| max.saturating_sub(refuse));
        #[expect(clippy::disallowed_methods, reason = "clamped to MAX_PERMITS")]
        let places = Semaphore::new(max);
        Self { places: Arc::new(places), crowded_at }
    }

    /// Whether the last places are reached: they are kept for the
    /// calls that exist, so new ones are refused before a connection stops.
    pub(super) fn is_crowded(&self) -> bool {
        self.places.available_permits() <= self.crowded_at
    }

    /// The place of an event raised now; `None` past the bound, for the second
    /// event of one message.
    pub(super) fn place(&self) -> Option<OwnedSemaphorePermit> {
        self.places.clone().try_acquire_owned().ok()
    }
}

/// What decides whether a connection's message is taken now.
#[derive(Clone, Copy)]
pub(super) struct Intake<'a> {
    pub gate: &'a StreamGate,
    pub events: &'a mpsc::Sender<Queued>,
    /// Critical events wait for the queue: their retry is a turn of the owner,
    /// which asks again.
    pub deferring: bool,
}

impl Intake<'_> {
    /// Resolves while the queue has room for the event of a connection's
    /// message, or has no consumer left. The owner is the queue's one producer,
    /// so the room stays until its next turn.
    pub(super) async fn has_room(self) {
        if self.deferring {
            std::future::pending::<()>().await;
        }
        drop(self.gate.places.acquire().await);
        drop(self.events.reserve().await);
    }
}
