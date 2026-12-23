//! What waits to be written on one connection. A sender never waits: it leaves
//! its message here or is refused (ADR-0033).

use std::collections::VecDeque;
use std::sync::Mutex;

use sip_message::Bytes;
use tokio::sync::Notify;

use super::counters::CloseReason;
use crate::poison;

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
    /// The bytes of `messages` and of the one being written.
    bytes: usize,
    ending: Option<Ending>,
}

/// Why a message was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    /// The bound is reached: the connection is cut.
    Full,
    /// The connection is ending.
    Ending,
}

#[derive(Debug)]
pub(super) struct Outbox {
    waiting: Mutex<Waiting>,
    /// Woken for the writer, the one task that takes messages.
    changed: Notify,
    /// Woken for the connection's task, the one that waits for a cut.
    cut: Notify,
    max_bytes: usize,
}

impl Outbox {
    pub fn new(max_bytes: usize) -> Self {
        Self { waiting: Mutex::default(), changed: Notify::new(), cut: Notify::new(), max_bytes }
    }

    pub fn push(&self, message: Bytes) -> Result<(), Refused> {
        let mut waiting = poison::outbox(&self.waiting);
        if waiting.ending.is_some() {
            return Err(Refused::Ending);
        }
        let bytes = waiting.bytes.saturating_add(message.len());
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

    /// Take no more, and end once everything that waits is written.
    pub fn finish(&self) {
        poison::outbox(&self.waiting).ending.get_or_insert(Ending::Drained);
        self.changed.notify_one();
    }

    pub fn is_ending(&self) -> bool {
        poison::outbox(&self.waiting).ending.is_some()
    }

    /// The messages not taken by the writer.
    pub fn depth(&self) -> usize {
        poison::outbox(&self.waiting).messages.len()
    }

    /// The next message to write; `None` once the connection is ending and
    /// nothing waits.
    pub async fn next(&self) -> Option<Bytes> {
        loop {
            {
                let mut waiting = poison::outbox(&self.waiting);
                if let Some(message) = waiting.messages.pop_front() {
                    return Some(message);
                }
                if waiting.ending.is_some() {
                    return None;
                }
            }
            self.changed.notified().await;
        }
    }

    /// A message of `len` bytes left.
    pub fn written(&self, len: usize) {
        let mut waiting = poison::outbox(&self.waiting);
        waiting.bytes = waiting.bytes.saturating_sub(len);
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
