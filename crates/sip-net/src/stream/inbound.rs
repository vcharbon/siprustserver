//! What a stream endpoint received and nobody took yet: a lane per authenticated
//! peer, whatever its connections, and one per connection of nobody known; the lanes
//! taken in turn, one message each.
//!
//! A message needs a place before it enters, in its lane and in
//! the endpoint. A connection without one is not read, so its transport slows
//! its peer, and no other connection waits for it. What such a peer sent waits
//! out of sight, so each of its messages tells how long the connection has been
//! [`Behind`]. The queue's own delay is that of the connections that are not: a
//! peer that sends more than is taken keeps its messages waiting, not others.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::Duration;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use super::limits::StreamLimits;
use super::rate::Rate;
use super::secure::PeerName;
use crate::poison;
use crate::queue::QueueLoad;
use crate::types::{ConnectionId, RecvDisposition, RecvTap, UdpPacket};

/// `count` places, one at least.
fn places(count: usize) -> Arc<Semaphore> {
    #[expect(clippy::disallowed_methods, reason = "clamped to MAX_PERMITS")]
    let places = Semaphore::new(count.clamp(1, Semaphore::MAX_PERMITS));
    Arc::new(places)
}

/// The places of one connection, or of all those of one authenticated peer.
#[derive(Debug)]
pub(super) struct Lane {
    id: u64,
    messages: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
    max_bytes: u32,
    /// How many of its messages wait aside.
    aside: AtomicUsize,
    /// Until when it has spent what may be refused of it.
    refused_until: Mutex<Instant>,
}

impl Lane {
    fn new(id: u64, limits: &StreamLimits) -> Self {
        let max_bytes = u32::try_from(limits.max_queued_bytes).unwrap_or(u32::MAX).max(1);
        Self {
            id,
            messages: places(limits.max_queued),
            bytes: places(usize::try_from(max_bytes).unwrap_or(usize::MAX)),
            max_bytes,
            aside: AtomicUsize::default(),
            refused_until: Mutex::new(Instant::now()),
        }
    }

    /// One more of its messages is refused before it entered: how long its connection
    /// goes unread for it, at the rate of `refused`.
    pub fn wait_of_one_refused(&self, refused: Rate) -> Duration {
        refused.wait_for_one(&mut poison::inbound(&self.refused_until), Instant::now())
    }

    /// What a message of `len` bytes takes: all the lane's when it is longer,
    /// so it enters an empty one.
    fn share(&self, len: usize) -> u32 {
        u32::try_from(len).unwrap_or(u32::MAX).min(self.max_bytes)
    }
}

/// The place of one message, given back when dropped.
#[derive(Debug)]
pub(super) struct Place {
    _message: OwnedSemaphorePermit,
    _bytes: OwnedSemaphorePermit,
    _endpoint: OwnedSemaphorePermit,
    lane: Arc<Lane>,
}

/// One of the messages of a lane that wait aside, no longer once dropped.
#[derive(Debug)]
struct Aside(Arc<Lane>);

impl Aside {
    /// `None` where `most` of them wait.
    fn among(lane: &Arc<Lane>, most: usize) -> Option<Self> {
        let one_more = |n: usize| (n < most).then(|| n.saturating_add(1));
        lane.aside.fetch_update(Relaxed, Relaxed, one_more).ok()?;
        Some(Self(lane.clone()))
    }
}

impl Drop for Aside {
    fn drop(&mut self) {
        self.0.aside.fetch_sub(1, Relaxed);
    }
}

/// The place a taken message still has in the queue of its connection, or of its peer,
/// until it and what [`shares`](Self::share) it are dropped: a consumer keeps it for as
/// long as what the message raised waits in a queue of its own, so their part of that
/// queue is bounded too. A clone holds none: a packet that is
/// recorded or peeked at never stops its connection.
#[derive(Debug, Default)]
pub struct QueuePlace {
    held: Option<Arc<Place>>,
    _aside: Option<Aside>,
}

impl QueuePlace {
    /// The same place, held once more.
    pub fn share(&self) -> Self {
        Self { held: self.held.clone(), _aside: None }
    }

    /// The place of what waits behind the work of calls: none in its connection's
    /// queue, so its calls are read however long it waits. `None` where `most` of
    /// the messages of its peer wait so, on whatever connection, or of that connection
    /// where nobody is authenticated.
    pub fn set_aside(&self, most: usize) -> Option<Self> {
        let Some(place) = self.held.as_ref() else { return Some(Self::default()) };
        Some(Self { held: None, _aside: Some(Aside::among(&place.lane, most)?) })
    }

    /// Whether [`set_aside`](Self::set_aside) gives one now.
    pub fn has_room_aside(&self, most: usize) -> bool {
        self.held.as_ref().is_none_or(|place| place.lane.aside.load(Relaxed) < most)
    }
}

impl Clone for QueuePlace {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// Alike whatever they hold: a place is no part of what was received.
impl PartialEq for QueuePlace {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for QueuePlace {}

struct Waiting {
    entered: Instant,
    /// Since when its connection was behind when it entered.
    behind: Option<Instant>,
    packet: UdpPacket,
    place: Place,
}

#[derive(Default)]
struct Held {
    /// The messages of each lane, oldest first. One with none has no entry.
    waiting: HashMap<u64, VecDeque<Waiting>>,
    /// The lanes of `waiting`, the next one taken first.
    turns: VecDeque<u64>,
    /// Since when each connection that is behind has been.
    behind: HashMap<ConnectionId, Instant>,
    /// The lane of each authenticated peer, for as long as it has a connection or
    /// something of it waits.
    lanes: HashMap<PeerName, Weak<Lane>>,
    /// The number the next lane has.
    next_lane: u64,
    depth: usize,
    closed: bool,
}

impl Held {
    /// How long the next message of a connection that is not behind has waited.
    fn wait(&self) -> Duration {
        let mut heads = self.turns.iter().filter_map(|lane| self.waiting.get(lane)?.front());
        let next = heads.find(|head| head.behind.is_none());
        next.map_or(Duration::ZERO, |next| next.entered.elapsed())
    }

    fn new_lane(&mut self, limits: &StreamLimits) -> Arc<Lane> {
        self.next_lane = self.next_lane.wrapping_add(1);
        Arc::new(Lane::new(self.next_lane, limits))
    }

    fn lane_of(&mut self, limits: &StreamLimits, peer: &PeerName) -> Arc<Lane> {
        if let Some(lane) = self.lanes.get(peer).and_then(Weak::upgrade) {
            return lane;
        }
        self.lanes.retain(|_, lane| lane.strong_count() > 0);
        let lane = self.new_lane(limits);
        self.lanes.insert(peer.clone(), Arc::downgrade(&lane));
        lane
    }

    fn push(&mut self, waiting: Waiting) {
        let lane = waiting.place.lane.id;
        let before = self.waiting.entry(lane).or_default();
        if before.is_empty() {
            self.turns.push_back(lane);
        }
        before.push_back(waiting);
        self.depth = self.depth.saturating_add(1);
    }

    fn pop(&mut self) -> Option<UdpPacket> {
        let lane = self.turns.pop_front()?;
        let of_lane = self.waiting.get_mut(&lane)?;
        let waiting = of_lane.pop_front()?;
        if of_lane.is_empty() {
            self.waiting.remove(&lane);
        } else {
            self.turns.push_back(lane);
        }
        self.depth = self.depth.saturating_sub(1);
        let behind_for = |since: Instant| u32::try_from(since.elapsed().as_millis());
        let behind_ms = waiting.behind.map_or(0, |since| behind_for(since).unwrap_or(u32::MAX));
        let queued = QueuePlace { held: Some(Arc::new(waiting.place)), _aside: None };
        Some(UdpPacket { behind_ms, queued, ..waiting.packet })
    }
}

/// A connection that went unread and has not caught up: its peer's messages
/// have waited as long as this at most. Dropped once it finds nothing more to
/// read.
pub(super) struct Behind<'a> {
    inbound: &'a Inbound,
    connection: ConnectionId,
}

impl Drop for Behind<'_> {
    fn drop(&mut self) {
        self.inbound.lock().behind.remove(&self.connection);
    }
}

pub(super) struct Inbound {
    held: Mutex<Held>,
    filled: Notify,
    places: Arc<Semaphore>,
    max: usize,
    tap: OnceLock<RecvTap>,
}

impl Inbound {
    /// At most `max` messages wait, all connections together.
    pub fn new(max: usize) -> Self {
        Self {
            held: Mutex::default(),
            filled: Notify::new(),
            places: places(max),
            max,
            tap: OnceLock::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Held> {
        poison::inbound(&self.held)
    }

    /// The lane of a new connection, held to `limits`: that of the others of `peer`,
    /// where it is authenticated.
    pub fn lane(&self, limits: &StreamLimits, peer: Option<&PeerName>) -> Arc<Lane> {
        let mut held = self.lock();
        match peer {
            Some(peer) => held.lane_of(limits, peer),
            None => held.new_lane(limits),
        }
    }

    pub fn capacity(&self) -> usize {
        self.max
    }

    pub fn install_tap(&self, tap: RecvTap) {
        let _ = self.tap.set(tap);
    }

    /// The place of a message of `len` bytes in `lane`, when there is one now.
    pub fn free_place(&self, lane: &Arc<Lane>, len: usize) -> Option<Place> {
        Some(Place {
            _message: lane.messages.clone().try_acquire_owned().ok()?,
            _bytes: lane.bytes.clone().try_acquire_many_owned(lane.share(len)).ok()?,
            _endpoint: self.places.clone().try_acquire_owned().ok()?,
            lane: lane.clone(),
        })
    }

    /// [`free_place`](Self::free_place), waited for. Connections get the
    /// endpoint's places in the order they asked.
    pub async fn place(&self, lane: &Arc<Lane>, len: usize) -> Option<Place> {
        Some(Place {
            _message: lane.messages.clone().acquire_owned().await.ok()?,
            _bytes: lane.bytes.clone().acquire_many_owned(lane.share(len)).await.ok()?,
            _endpoint: self.places.clone().acquire_owned().await.ok()?,
            lane: lane.clone(),
        })
    }

    /// `connection` is behind from now on.
    pub fn behind(&self, connection: ConnectionId) -> Behind<'_> {
        self.lock().behind.insert(connection, Instant::now());
        Behind { inbound: self, connection }
    }

    /// Queues `packet` of `connection`; `false` once closed. The tap hears of
    /// it before a reader can take it.
    pub fn put(&self, connection: ConnectionId, packet: UdpPacket, place: Place) -> bool {
        let mut held = self.lock();
        if held.closed {
            return false;
        }
        if let Some(tap) = self.tap.get() {
            tap(&packet, RecvDisposition::Delivered);
        }
        let behind = held.behind.get(&connection).copied();
        held.push(Waiting { entered: Instant::now(), behind, packet, place });
        drop(held);
        self.filled.notify_one();
        true
    }

    /// Tells the tap that `packet` found no place.
    pub fn refused(&self, packet: &UdpPacket) {
        if let Some(tap) = self.tap.get() {
            tap(packet, RecvDisposition::InboxOverflow);
        }
    }

    /// The next message; `None` once closed. Cancellation-safe. Each one spends
    /// a unit of the task's cooperative budget, as
    /// [`PacketQueue::take`](crate::queue::PacketQueue::take) does.
    pub async fn take(&self) -> Option<UdpPacket> {
        loop {
            let filled = self.filled.notified();
            {
                let budget = std::future::poll_fn(tokio::task::coop::poll_proceed).await;
                let mut held = self.lock();
                if let Some(packet) = held.pop() {
                    budget.made_progress();
                    return Some(packet);
                }
                if held.closed {
                    return None;
                }
            }
            filled.await;
        }
    }

    pub fn poll(&self) -> Option<UdpPacket> {
        self.lock().pop()
    }

    /// The messages that wait, each lane's oldest first.
    pub fn peek_all(&self) -> Vec<UdpPacket> {
        let held = self.lock();
        let lanes = held.turns.iter().filter_map(|lane| held.waiting.get(lane));
        lanes.flatten().map(|waiting| waiting.packet.clone()).collect()
    }

    /// How many messages wait here, and how long the next one of a connection
    /// that is not behind has.
    pub fn load(&self) -> QueueLoad {
        let held = self.lock();
        QueueLoad { depth: held.depth, wait: held.wait() }
    }

    /// Whether it takes nothing more, its endpoint being dropped.
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Drops what waits and takes nothing more.
    pub fn close(&self) {
        let mut held = self.lock();
        held.closed = true;
        held.waiting.clear();
        held.turns.clear();
        held.depth = 0;
        drop(held);
        self.filled.notify_waiters();
    }
}

#[cfg(test)]
#[path = "inbound_tests.rs"]
mod tests;
