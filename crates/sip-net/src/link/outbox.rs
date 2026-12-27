//! What was given to one link and its far machine may not have. A sender never waits: it
//! leaves its message here or is refused (ADR-0033).
//!
//! A message stays until the far machine acknowledged its last byte, where the stream
//! tells how many it did, so that nothing is lost with a connection but what that machine
//! had and its process did not read. Where the stream does not tell, a written message is
//! gone.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use sip_message::Bytes;
use tokio::sync::Notify;

use crate::poison;

/// The answer to a keepalive.
const PONG: &[u8] = b"\r\n";

/// One message given to a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Given {
    pub message: Bytes,
    /// Who else may take it where the far end is lost.
    pub other: Option<SocketAddr>,
}

/// What the writer writes next.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Turn {
    Pong,
    Message(Bytes),
}

impl Turn {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Pong => PONG,
            Self::Message(message) => message,
        }
    }
}

/// Why a message was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    Full,
    Ending,
}

#[derive(Debug, Default)]
struct Waiting {
    /// The messages not wholly written, the oldest first.
    messages: VecDeque<Given>,
    /// The bytes of `messages`.
    bytes: usize,
    /// The messages written on the connection open now, each with the count of its bytes
    /// at which it ends, until the far machine has them. No more than the kernel holds of
    /// a connection.
    kept: VecDeque<(u64, Given)>,
    /// The bytes written on that connection.
    written: u64,
    /// Whether a keepalive waits for its answer: one answers them all.
    pong: bool,
    is_ending: bool,
}

impl Waiting {
    fn forget(&mut self, acknowledged: u64) {
        while self.kept.front().is_some_and(|(end, _)| *end <= acknowledged) {
            self.kept.pop_front();
        }
    }
}

#[derive(Debug)]
pub(super) struct Outbox {
    waiting: Mutex<Waiting>,
    /// How many bytes written on the connection open now its far machine has.
    acknowledged: Arc<AtomicU64>,
    /// Woken for the writer, the one task that takes messages.
    changed: Notify,
    max_bytes: usize,
}

impl Outbox {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            waiting: Mutex::default(),
            acknowledged: Arc::default(),
            changed: Notify::new(),
            max_bytes,
        }
    }

    /// Where the connection says how many of its bytes its far machine has.
    pub fn acknowledged(&self) -> Arc<AtomicU64> {
        self.acknowledged.clone()
    }

    pub fn push(&self, given: Given) -> Result<(), Refused> {
        let mut waiting = poison::link(&self.waiting);
        if waiting.is_ending {
            return Err(Refused::Ending);
        }
        let bytes = waiting.bytes.saturating_add(given.message.len());
        if bytes > self.max_bytes {
            return Err(Refused::Full);
        }
        waiting.bytes = bytes;
        waiting.messages.push_back(given);
        drop(waiting);
        self.changed.notify_one();
        Ok(())
    }

    /// Answers a keepalive (RFC 5626 §4.4.1), ahead of the messages that wait.
    pub fn answer_ping(&self) {
        poison::link(&self.waiting).pong = true;
        self.changed.notify_one();
    }

    /// Take no more, and end once everything that waits is written.
    pub fn finish(&self) {
        poison::link(&self.waiting).is_ending = true;
        self.changed.notify_one();
    }

    pub fn is_ending(&self) -> bool {
        poison::link(&self.waiting).is_ending
    }

    /// What to write next, which waits on until it is [`written`](Self::written); `None`
    /// once the link is ending and nothing waits.
    pub async fn next(&self) -> Option<Turn> {
        loop {
            {
                let mut waiting = poison::link(&self.waiting);
                if std::mem::take(&mut waiting.pong) {
                    return Some(Turn::Pong);
                }
                if let Some(given) = waiting.messages.front() {
                    return Some(Turn::Message(given.message.clone()));
                }
                if waiting.is_ending {
                    return None;
                }
            }
            self.changed.notified().await;
        }
    }

    /// `turn`, what [`next`](Self::next) gave last, is written.
    pub fn written(&self, turn: &Turn) {
        let acknowledged = self.acknowledged.load(Relaxed);
        let mut waiting = poison::link(&self.waiting);
        let len = turn.bytes().len();
        let end = waiting.written.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
        waiting.written = end;
        if matches!(turn, Turn::Message(_)) {
            waiting.bytes = waiting.bytes.saturating_sub(len);
            let given = waiting.messages.pop_front();
            waiting.kept.extend(given.map(|given| (end, given)));
        }
        waiting.forget(acknowledged);
    }

    /// The far machine still acknowledges, however slowly it reads: it will have all that is
    /// written, which is given to nobody else.
    pub fn leave_written(&self) {
        poison::link(&self.waiting).kept.clear();
    }

    /// The connection is lost and another is to carry the link on: what the far machine
    /// may not have is written again, ahead of what waits.
    pub fn rewind(&self) {
        let acknowledged = self.acknowledged.swap(0, Relaxed);
        let mut waiting = poison::link(&self.waiting);
        waiting.forget(acknowledged);
        waiting.written = 0;
        waiting.pong = false;
        while let Some((_, given)) = waiting.kept.pop_back() {
            waiting.bytes = waiting.bytes.saturating_add(given.message.len());
            waiting.messages.push_front(given);
        }
    }

    /// Takes no more, and gives every message the far machine may not have, the oldest
    /// first, once its writer is no more.
    pub fn take_all(&self) -> Vec<Given> {
        self.finish();
        self.rewind();
        let mut waiting = poison::link(&self.waiting);
        waiting.bytes = 0;
        std::mem::take(&mut waiting.messages).into()
    }
}

#[cfg(test)]
#[path = "outbox_tests.rs"]
mod tests;
