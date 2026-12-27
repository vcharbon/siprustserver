//! What both ends of a link share: its bounds, its counts, and what arrived for each
//! outside address and nobody took yet.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use sip_clock::Clock;
use sip_message::Bytes;

use super::facts::{Outside, Stated};
use super::line::Line;
use crate::net::Counters;
use crate::poison;
use crate::queue::PacketQueue;
use crate::stream::StreamLimits;
use crate::types::{SendError, SendErrorKind, UdpPacket, UnreachedTap};

/// The bounds of each connection of a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkLimits {
    /// The longest message, in bytes: what a peer may send and what the link states of
    /// it, a certificate's facts at most.
    pub max_message: usize,
    /// The messages that wait to be taken, per outside address. Past them the end stops
    /// reading, so the other has no more room and refuses at once what it is given.
    pub max_queued: usize,
    /// The most bytes that wait to be written: those of every customer together, for as
    /// long as a dead node is not known to be. A message past them is refused, and the
    /// connection goes on.
    pub max_unwritten: usize,
    /// The longest time one message may take to be written.
    pub write_within: Duration,
    /// The longest time to open the connection.
    pub connect_within: Duration,
    /// The pause before a connection that ended is opened again.
    pub reopened_after: Duration,
    /// The most connections a worker holds.
    pub max_lines: usize,
}

impl LinkLimits {
    pub const DEFAULT: Self = Self {
        max_message: StreamLimits::DEFAULT.max_message + 98_304,
        max_queued: 8_192,
        max_unwritten: 8 * 1_024 * 1_024,
        write_within: Duration::from_secs(10),
        connect_within: Duration::from_millis(500),
        reopened_after: Duration::from_millis(100),
        max_lines: 64,
    };
}

impl Default for LinkLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What an end counts since it was made, and the connections open now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkCounters {
    pub open: u64,
    pub opened: u64,
    /// Messages dropped alone, that state no or no sound origin, and connections ended
    /// by this end, that no more split into messages.
    pub misread: u64,
    /// Accepted from an address that may not be the other end, or past
    /// [`max_lines`](LinkLimits::max_lines), and closed unread.
    pub turned_away: u64,
    /// Messages for an outside address this end does not serve.
    pub unserved: u64,
    /// Messages not sent: no connection to carry them, or no room on it.
    pub unsent: u64,
}

#[derive(Debug, Default)]
pub(super) struct Tally {
    pub opened: AtomicU64,
    pub misread: AtomicU64,
    pub turned_away: AtomicU64,
    pub unserved: AtomicU64,
    pub unsent: AtomicU64,
}

pub(super) fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Relaxed);
}

/// What arrived for one outside address.
pub(super) struct Inlet {
    pub outside: Outside,
    pub queue: PacketQueue,
    pub counters: Counters,
    /// The line it was last heard on, 0 before any.
    pub heard_on: AtomicU32,
    /// Told of each message no link took.
    pub unreached: OnceLock<UnreachedTap>,
}

impl Inlet {
    /// Queues `packet`, whose room is that of the line it was to leave by.
    pub fn give_back(&self, packet: UdpPacket) {
        self.count(self.queue.give_back(packet));
    }

    fn count(&self, is_queued: bool) {
        let counted = if is_queued { &self.counters.enqueued } else { &self.counters.tail_dropped };
        bump(counted);
    }

    pub fn tell_unreached(&self, message: &[u8], to: SocketAddr) {
        if let Some(tap) = self.unreached.get() {
            tap(Bytes::copy_from_slice(message), to);
        }
    }
}

/// One end of a link: its open connections and an inlet per outside address.
pub(super) struct End {
    pub limits: LinkLimits,
    pub clock: Clock,
    pub tally: Tally,
    inlets: Vec<Arc<Inlet>>,
    lines: Mutex<Vec<Arc<Line>>>,
}

impl End {
    pub fn new(outsides: &[Outside], limits: LinkLimits, clock: Clock) -> Self {
        let inlet = |outside: &Outside| {
            Arc::new(Inlet {
                outside: *outside,
                queue: PacketQueue::new(limits.max_queued),
                counters: Counters::default(),
                heard_on: AtomicU32::default(),
                unreached: OnceLock::new(),
            })
        };
        Self {
            limits,
            clock,
            tally: Tally::default(),
            inlets: outsides.iter().map(inlet).collect(),
            lines: Mutex::default(),
        }
    }

    pub fn inlets(&self) -> &[Arc<Inlet>] {
        &self.inlets
    }

    /// What `message`, which came on a line, states, and it without; a message that
    /// states nothing sound is counted and gone, the line going on.
    pub fn read<S: Stated>(&self, message: &[u8]) -> Option<(S, Bytes)> {
        S::take(message).inspect_err(|_| bump(&self.tally.misread)).ok()
    }

    pub fn inlet(&self, outside: Outside) -> Option<&Arc<Inlet>> {
        self.inlets.iter().find(|inlet| inlet.outside == outside)
    }

    /// Counts a message of `line` for `outside`, which this end does not serve.
    pub fn count_unserved(&self, line: &Line, outside: Outside) {
        if self.tally.unserved.fetch_add(1, Relaxed) == 0 {
            tracing::warn!(from = %line.far, ?outside,
                "messages come for an outside address not served here");
        }
    }

    /// Queues `packet`, which came for `outside` on `line`, once there is room for it: the
    /// line is not read meanwhile.
    pub async fn deliver(&self, line: &Line, outside: Outside, packet: UdpPacket) {
        let Some(inlet) = self.inlet(outside) else {
            return self.count_unserved(line, outside);
        };
        inlet.heard_on.store(line.serial, Relaxed);
        let arrival_ms = self.now_ms();
        inlet.count(inlet.queue.offer_in_turn(UdpPacket { arrival_ms, ..packet }).await);
    }

    /// Holds `line`; `false` past the most it may hold.
    pub fn hold(&self, line: &Arc<Line>) -> bool {
        let mut lines = poison::link(&self.lines);
        if lines.len() >= self.limits.max_lines {
            return false;
        }
        lines.push(line.clone());
        bump(&self.tally.opened);
        true
    }

    pub fn let_go(&self, line: &Line) {
        poison::link(&self.lines).retain(|held| held.serial != line.serial);
    }

    /// `line` takes no more, and `give_back` each message on it that was not wholly
    /// written, with what it states: the other end has no part of it.
    pub fn take_back<S: Stated>(&self, line: &Line, give_back: impl Fn(&Inlet, S, Bytes)) {
        line.outbox.finish();
        for message in line.outbox.take_unwritten() {
            let Ok((facts, message)) = S::take(&message) else { continue };
            if let Some(inlet) = self.inlet(facts.outside()) {
                give_back(inlet, facts, message);
            }
        }
    }

    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.now_ms()).unwrap_or(0)
    }

    /// The most recent line that takes messages and that `sought` holds for.
    pub fn line(&self, sought: impl Fn(&Line) -> bool) -> Option<Arc<Line>> {
        let lines = poison::link(&self.lines);
        lines.iter().rev().find(|line| !line.outbox.is_ending() && sought(line)).cloned()
    }

    /// Puts `message` on `line`, stating `facts`; refused where there is none or it has no
    /// room.
    pub fn put(
        &self,
        line: Option<Arc<Line>>,
        facts: &impl Stated,
        message: &[u8],
    ) -> Result<(), SendError> {
        let refused = |kind, message: &str| {
            bump(&self.tally.unsent);
            Err(SendError { message: message.to_string(), kind })
        };
        let Some(line) = line else {
            return refused(SendErrorKind::NotConnected, "no link carries it");
        };
        let Ok(message) = facts.stamp(message) else {
            return refused(SendErrorKind::NotConnected, "it cannot state whose it is");
        };
        if message.len() > self.limits.max_message {
            return refused(SendErrorKind::MessageTooLong, "longer than a link carries");
        }
        match line.outbox.push_within(message) {
            Ok(()) => Ok(()),
            Err(_) => refused(SendErrorKind::WouldBlock, "the link has no room"),
        }
    }

    pub fn counters(&self) -> LinkCounters {
        let read = |counter: &AtomicU64| counter.load(Relaxed);
        LinkCounters {
            open: u64::try_from(poison::link(&self.lines).len()).unwrap_or(u64::MAX),
            opened: read(&self.tally.opened),
            misread: read(&self.tally.misread),
            turned_away: read(&self.tally.turned_away),
            unserved: read(&self.tally.unserved),
            unsent: read(&self.tally.unsent),
        }
    }

    /// Ends every line once what waits on it is written, and every inlet.
    pub fn release(&self) {
        poison::link(&self.lines).iter().for_each(|line| line.outbox.finish());
        self.inlets.iter().for_each(|inlet| inlet.queue.close());
    }
}
