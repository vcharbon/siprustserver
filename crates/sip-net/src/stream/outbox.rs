//! What waits to be written on one connection. A sender never waits: it leaves
//! its message here or is refused (ADR-0033).

use std::collections::VecDeque;
use std::sync::Mutex;

use sip_message::Bytes;
use tokio::sync::Notify;

use super::counters::CloseReason;
use crate::poison;

/// The answer to a keepalive.
const PONG: Bytes = Bytes::from_static(b"\r\n");

/// How a connection was asked to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// Once everything that waits is written.
    Drained,
    /// At once.
    Cut(CloseReason),
}

#[derive(Debug, Default)]
struct Waiting {
    messages: VecDeque<Bytes>,
    /// Whether the writer holds a message not wholly written.
    in_hand: bool,
    /// Whether a keepalive waits for its answer: one answers them all.
    pong: bool,
    /// The bytes of `messages`, of the answer and of what the writer holds.
    bytes: usize,
    /// Whether the connection is open: until then a message past the bound is
    /// refused alone.
    opened: bool,
    ending: Option<Ending>,
}

/// Why a message was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    /// The bound is reached: an open connection is cut.
    Full,
    /// The connection is ending.
    Ending,
    /// No connection serves the address, and none may be opened there.
    Unserved,
}

#[derive(Debug)]
pub(super) struct Outbox {
    waiting: Mutex<Waiting>,
    /// Woken for the writer, the one task that takes messages.
    changed: Notify,
    /// Woken for the connection's task, the one that waits for a cut.
    cut: Notify,
    /// Woken for that task when the connection begins to end.
    ended: Notify,
    max_bytes: usize,
}

impl Outbox {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            waiting: Mutex::default(),
            changed: Notify::new(),
            cut: Notify::new(),
            ended: Notify::new(),
            max_bytes,
        }
    }

    pub fn open(&self) {
        poison::outbox(&self.waiting).opened = true;
    }

    pub fn push(&self, message: Bytes) -> Result<(), Refused> {
        let mut waiting = poison::outbox(&self.waiting);
        if waiting.ending.is_some() {
            return Err(Refused::Ending);
        }
        let bytes = waiting.bytes.saturating_add(message.len());
        if bytes > self.max_bytes && !waiting.opened {
            return Err(Refused::Full);
        }
        if bytes > self.max_bytes {
            waiting.ending = Some(Ending::Cut(CloseReason::NotReading));
            drop(waiting);
            self.cut.notify_one();
            return Err(Refused::Full);
        }
        waiting.bytes = bytes;
        waiting.messages.push_back(message);
        drop(waiting);
        self.changed.notify_one();
        Ok(())
    }

    /// Answers a keepalive (RFC 5626 §4.4.1), ahead of the messages that wait.
    pub fn answer_ping(&self) {
        let mut waiting = poison::outbox(&self.waiting);
        if waiting.pong || waiting.ending.is_some() {
            return;
        }
        waiting.pong = true;
        waiting.bytes = waiting.bytes.saturating_add(PONG.len());
        drop(waiting);
        self.changed.notify_one();
    }

    /// Take no more, and end once everything that waits is written.
    pub fn finish(&self) {
        poison::outbox(&self.waiting).ending.get_or_insert(Ending::Drained);
        self.changed.notify_one();
        self.ended.notify_one();
    }

    pub fn is_ending(&self) -> bool {
        poison::outbox(&self.waiting).ending.is_some()
    }

    /// The messages not wholly written.
    pub fn unwritten(&self) -> usize {
        let waiting = poison::outbox(&self.waiting);
        waiting.messages.len().saturating_add(usize::from(waiting.in_hand))
    }

    /// Every message that waits, the oldest first; none waits after.
    pub fn take_waiting(&self) -> VecDeque<Bytes> {
        let mut waiting = poison::outbox(&self.waiting);
        waiting.bytes = 0;
        std::mem::take(&mut waiting.messages)
    }

    /// The next message to write; `None` once the connection is ending and
    /// nothing waits.
    pub async fn next(&self) -> Option<Bytes> {
        loop {
            {
                let mut waiting = poison::outbox(&self.waiting);
                if std::mem::take(&mut waiting.pong) {
                    return Some(PONG);
                }
                if let Some(message) = waiting.messages.pop_front() {
                    waiting.in_hand = true;
                    return Some(message);
                }
                if waiting.ending.is_some() {
                    return None;
                }
            }
            self.changed.notified().await;
        }
    }

    /// What [`next`](Self::next) gave last left, `len` bytes of it.
    pub fn written(&self, len: usize) {
        let mut waiting = poison::outbox(&self.waiting);
        waiting.bytes = waiting.bytes.saturating_sub(len);
        waiting.in_hand = false;
    }

    /// Waits until the connection begins to end.
    pub async fn until_ending(&self) {
        while !self.is_ending() {
            self.ended.notified().await;
        }
    }

    /// Waits for a cut, and answers its reason.
    pub async fn until_cut(&self) -> CloseReason {
        loop {
            self.cut.notified().await;
            if let Some(Ending::Cut(reason)) = poison::outbox(&self.waiting).ending {
                return reason;
            }
        }
    }
}
