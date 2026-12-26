//! What both ends of a link share: its bounds, its counts, and what arrived for each
//! outside address and nobody took yet.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sip_clock::Clock;

use super::envelope::{Facts, Outside};
use super::line::Line;
use crate::net::Counters;
use crate::poison;
use crate::queue::PacketQueue;
use crate::stream::StreamLimits;
use crate::types::{SendError, SendErrorKind, UdpPacket};

/// The bounds of each connection of a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkLimits {
    /// The longest message, in bytes: what a peer may send and what the proxy adds.
    pub max_message: usize,
    /// The messages that wait to be taken, per outside address.
    pub max_queued: usize,
    /// The most bytes that wait to be written: those of every customer together, for as
    /// long as a dead node is not known to be. A message past them is refused, and the
    /// connection goes on.
    pub max_unwritten: usize,
    /// The longest time one message may take to be written.
    pub write_within: Duration,
    /// The longest time to open the connection.
    pub connect_within: Duration,
    /// The longest time the other end takes to say who it is.
    pub greeted_within: Duration,
    /// The pause before a connection that ended is opened again.
    pub reopened_after: Duration,
    /// The most connections a worker holds.
    pub max_lines: usize,
}

impl LinkLimits {
    pub const DEFAULT: Self = Self {
        max_message: StreamLimits::DEFAULT.max_message + 8_192,
        max_queued: 8_192,
        max_unwritten: 8 * 1_024 * 1_024,
        write_within: Duration::from_secs(10),
        connect_within: Duration::from_millis(500),
        greeted_within: Duration::from_secs(2),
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
    /// Ended by this end over what the other wrote: no envelope, or one that end never
    /// writes.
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
}

/// One end of a link: its open connections and an inlet per outside address.
pub(super) struct End<Said> {
    pub limits: LinkLimits,
    pub clock: Clock,
    pub tally: Tally,
    inlets: Vec<Arc<Inlet>>,
    lines: Mutex<Vec<Arc<Line<Said>>>>,
}

impl<Said> End<Said> {
    pub fn new(outsides: &[Outside], limits: LinkLimits, clock: Clock) -> Self {
        let inlet = |outside: &Outside| {
            Arc::new(Inlet {
                outside: *outside,
                queue: PacketQueue::new(limits.max_queued),
                counters: Counters::default(),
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

    /// Queues `packet`, which came for `outside`.
    pub fn deliver(&self, outside: Outside, packet: UdpPacket) {
        let Some(inlet) = self.inlets.iter().find(|inlet| inlet.outside == outside) else {
            return bump(&self.tally.unserved);
        };
        let arrival_ms = u64::try_from(self.clock.now_ms()).unwrap_or(0);
        if inlet.queue.offer(UdpPacket { arrival_ms, ..packet }) {
            bump(&inlet.counters.enqueued);
        } else {
            bump(&inlet.counters.tail_dropped);
        }
    }

    /// Holds `line`; `false` past the most it may hold.
    pub fn hold(&self, line: &Arc<Line<Said>>) -> bool {
        let mut lines = poison::link(&self.lines);
        if lines.len() >= self.limits.max_lines {
            return false;
        }
        lines.push(line.clone());
        bump(&self.tally.opened);
        true
    }

    pub fn let_go(&self, line: &Line<Said>) {
        line.outbox.finish();
        poison::link(&self.lines).retain(|held| held.serial != line.serial);
    }

    /// The most recent line that takes messages and that `sought` holds for.
    pub fn line(&self, sought: impl Fn(&Line<Said>) -> bool) -> Option<Arc<Line<Said>>> {
        let lines = poison::link(&self.lines);
        lines.iter().rev().find(|line| !line.outbox.is_ending() && sought(line)).cloned()
    }

    /// Puts `message` on `line` behind `facts`; refused where there is none or it has no
    /// room.
    pub fn put(
        &self,
        line: Option<Arc<Line<Said>>>,
        facts: &Facts,
        message: &[u8],
    ) -> Result<(), SendError> {
        let refused = |kind, message: &str| {
            bump(&self.tally.unsent);
            Err(SendError { message: message.to_string(), kind })
        };
        let Some(line) = line else {
            return refused(SendErrorKind::NotConnected, "no link carries it");
        };
        if message.len() > self.limits.max_message {
            return refused(SendErrorKind::MessageTooLong, "longer than a link carries");
        }
        let Ok(envelope) = facts.around(message) else {
            return refused(SendErrorKind::NotConnected, "no sound facts of whose it is");
        };
        match line.outbox.push_within(envelope) {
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
