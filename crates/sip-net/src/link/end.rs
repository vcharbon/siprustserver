//! What both ends of a link share: its counts, and what arrived for each
//! outside address and nobody took yet.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};

use sip_clock::Clock;
use sip_message::Bytes;
use tokio::sync::Notify;

use super::facts::{Outside, Stated};
use super::holder::Holder;
use super::limits::LinkLimits;
use super::line::Line;
use super::outbox::{Given, Refused};
use crate::net::Counters;
use crate::poison;
use crate::queue::PacketQueue;
use crate::types::{SendError, SendErrorKind, UdpPacket, UnreachedTap, Unsent};

/// What an end counts since it was made, and the connections open now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkCounters {
    pub open: u64,
    /// Connections opened, those that resumed a link among them.
    pub opened: u64,
    /// Tries to open one that failed.
    pub unopened: u64,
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
    /// Links a new connection resumed.
    pub resumed: u64,
    /// Messages of a lost link given to another: those for a worker to the other owner of
    /// their call, those of a worker to the other proxy.
    pub to_the_other: u64,
    /// Messages for a peer nobody answered at given to the other proxy: by a proxy, those it
    /// gave back; by a worker, those it passed on.
    pub handed: u64,
    /// Links whose worker asked for no more.
    pub left: u64,
}

#[derive(Debug, Default)]
pub(super) struct Tally {
    pub opened: AtomicU64,
    pub unopened: AtomicU64,
    pub misread: AtomicU64,
    pub turned_away: AtomicU64,
    pub unserved: AtomicU64,
    pub unsent: AtomicU64,
    pub resumed: AtomicU64,
    pub to_the_other: AtomicU64,
    pub handed: AtomicU64,
    pub left: AtomicU64,
}

pub(super) fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Relaxed);
}

/// What arrived for one outside address.
pub(super) struct Inlet {
    pub outside: Outside,
    pub queue: PacketQueue,
    pub counters: Counters,
    pub holder: Holder,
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
            let message = Bytes::copy_from_slice(message);
            tap(Unsent { message, to, peer: None, may_leave_elsewhere: false });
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
    /// Told as a line is held or let go, and as one has all it was to have.
    settled: Notify,
}

impl End {
    pub fn new(outsides: &[Outside], limits: LinkLimits, clock: Clock) -> Self {
        let inlet = |outside: &Outside| {
            Arc::new(Inlet {
                outside: *outside,
                queue: PacketQueue::new(limits.max_queued),
                counters: Counters::default(),
                holder: Holder::default(),
                unreached: OnceLock::new(),
            })
        };
        Self {
            limits,
            clock,
            tally: Tally::default(),
            inlets: outsides.iter().map(inlet).collect(),
            lines: Mutex::default(),
            settled: Notify::new(),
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
        let arrival_ms = self.now_ms();
        inlet.count(inlet.queue.offer_in_turn(UdpPacket { arrival_ms, ..packet }).await);
    }

    /// Every line held, the oldest first.
    pub fn lines(&self) -> Vec<Arc<Line>> {
        poison::link(&self.lines).clone()
    }

    /// Holds `line`; `false` past `most` of them.
    pub fn hold(&self, line: &Arc<Line>, most: usize) -> bool {
        let mut lines = poison::link(&self.lines);
        if lines.len() >= most {
            return false;
        }
        lines.push(line.clone());
        bump(&self.tally.opened);
        self.settled.notify_waiters();
        true
    }

    /// Counts a connection that resumed a link.
    pub fn count_resumed(&self) {
        bump(&self.tally.opened);
        bump(&self.tally.resumed);
    }

    /// The lines of the far ends at `ip`, the most recent first.
    pub fn lines_from(&self, ip: IpAddr) -> Vec<Arc<Line>> {
        let lines = poison::link(&self.lines);
        lines.iter().rev().filter(|line| line.far.ip() == ip).cloned().collect()
    }

    /// Told that a line has all it was to have.
    pub fn tell_settled(&self) {
        self.settled.notify_waiters();
    }

    pub fn let_go(&self, line: &Line) {
        poison::link(&self.lines).retain(|held| held.serial != line.serial);
        self.settled.notify_waiters();
    }

    /// Asks the far end of each line, by the message `asking` makes for it, for no more, and
    /// waits until each line has all that was sent on it, and what it was given is written.
    pub async fn ask_for_no_more(&self, asking: impl Fn(&Line) -> Option<Bytes>) {
        loop {
            let mut settled = std::pin::pin!(self.settled.notified());
            settled.as_mut().enable();
            let lines = self.lines();
            for line in &lines {
                if let Some(message) = asking(line) {
                    line.ask_for_no_more(message);
                }
            }
            if lines.iter().all(|line| line.has_all()) {
                for line in &lines {
                    line.outbox.is_written().await;
                }
                return;
            }
            settled.await;
        }
    }

    /// `line` takes no more, and each message on it that the other end may not have goes on
    /// the line `another` finds for it, once, else to `give_back` with what it states. How
    /// many went on another.
    pub fn take_back<S: Stated>(
        &self,
        line: &Line,
        another: impl Fn(&Given) -> Option<Arc<Line>>,
        give_back: impl Fn(&Inlet, S, Bytes),
    ) -> u64 {
        let mut moved: u64 = 0;
        for given in line.outbox.take_all() {
            let last = Given { other: None, ..given.clone() };
            if another(&given).is_some_and(|other| other.outbox.push(last).is_ok()) {
                moved = moved.saturating_add(1);
                continue;
            }
            let Ok((facts, message)) = S::take(&given.message) else { continue };
            if let Some(inlet) = self.inlet(facts.outside()) {
                give_back(inlet, facts, message);
            }
        }
        moved
    }

    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.now_ms()).unwrap_or(0)
    }

    /// The most recent line that takes messages and that `sought` holds for.
    pub fn line(&self, sought: impl Fn(&Line) -> bool) -> Option<Arc<Line>> {
        let lines = poison::link(&self.lines);
        lines.iter().rev().find(|line| !line.outbox.is_ending() && sought(line)).cloned()
    }

    /// Puts `message`, stating `facts`, on the line `find` gives now, and with it who else
    /// may take it where that line is lost; refused where there is none or it has no room.
    /// `find` is asked again where the line ended meanwhile, so it gives none that ends.
    pub fn put(
        &self,
        find: impl Fn() -> Option<(Arc<Line>, Option<SocketAddr>)>,
        facts: &impl Stated,
        message: &[u8],
    ) -> Result<Arc<Line>, SendError> {
        let refused = |kind, message: &str| {
            bump(&self.tally.unsent);
            Err(SendError { message: message.to_string(), kind })
        };
        let Ok(message) = facts.stamp(message) else {
            return refused(SendErrorKind::NotConnected, "it cannot state whose it is");
        };
        if message.len() > self.limits.max_message {
            return refused(SendErrorKind::MessageTooLong, "longer than a link carries");
        }
        while let Some((line, other)) = find() {
            match line.outbox.push(Given { message: message.clone(), other }) {
                Ok(()) => return Ok(line),
                Err(Refused::Ending) => {}
                Err(Refused::Full) => {
                    return refused(SendErrorKind::WouldBlock, "the link has no room")
                }
            }
        }
        refused(SendErrorKind::NotConnected, "no link carries it")
    }

    pub fn counters(&self) -> LinkCounters {
        let read = |counter: &AtomicU64| counter.load(Relaxed);
        LinkCounters {
            open: u64::try_from(poison::link(&self.lines).len()).unwrap_or(u64::MAX),
            opened: read(&self.tally.opened),
            unopened: read(&self.tally.unopened),
            misread: read(&self.tally.misread),
            turned_away: read(&self.tally.turned_away),
            unserved: read(&self.tally.unserved),
            unsent: read(&self.tally.unsent),
            resumed: read(&self.tally.resumed),
            to_the_other: read(&self.tally.to_the_other),
            handed: read(&self.tally.handed),
            left: read(&self.tally.left),
        }
    }

    /// Ends every line once what waits on it is written, and every inlet.
    pub fn release(&self) {
        poison::link(&self.lines).iter().for_each(|line| line.outbox.finish());
        self.inlets.iter().for_each(|inlet| inlet.queue.close());
    }
}

#[cfg(test)]
#[path = "end_tests.rs"]
mod tests;
