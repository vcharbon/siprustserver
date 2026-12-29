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

use super::facts::Outside;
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

/// What a word of the link itself is about: the last one said of it alone is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum About {
    Leaving,
    Holding(Outside),
}

/// A word of the link itself, made as it is written: it may state how long ago something was.
pub(super) type Word = Box<dyn FnOnce() -> Option<Bytes> + Send>;

/// What the writer writes next.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Turn {
    Pong,
    /// A message of the link itself, kept for nobody.
    OfTheLink(Bytes),
    Message(Bytes),
}

impl Turn {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Pong => PONG,
            Self::OfTheLink(message) | Self::Message(message) => message,
        }
    }
}

/// Why a message was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    Full,
    Ending,
}

#[derive(Default)]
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
    /// Of the link itself, the oldest first: no more than one of each kind and address.
    of_the_link: VecDeque<(About, Word)>,
    /// Once the far end asked for no more, how many of `messages`, the oldest, are still
    /// written to it.
    still_written: Option<usize>,
    is_ending: bool,
}

impl Waiting {
    fn forget(&mut self, acknowledged: u64) {
        while self.kept.front().is_some_and(|(end, _)| *end <= acknowledged) {
            self.kept.pop_front();
        }
    }
}

pub(super) struct Outbox {
    waiting: Mutex<Waiting>,
    /// How many bytes written on the connection open now its far machine has.
    acknowledged: Arc<AtomicU64>,
    /// Woken for the writer, the one task that takes messages.
    changed: Notify,
    /// Woken as no message waits any more.
    emptied: Notify,
    max_bytes: usize,
}

impl Outbox {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            waiting: Mutex::default(),
            acknowledged: Arc::default(),
            changed: Notify::new(),
            emptied: Notify::new(),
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

    /// Writes `word`, one of the link itself, ahead of the messages that wait and whatever
    /// their room, in the place of one about the same that waits.
    pub fn say(&self, about: About, word: Word) {
        let mut waiting = poison::link(&self.waiting);
        waiting.of_the_link.retain(|(other, _)| *other != about);
        waiting.of_the_link.push_back((about, word));
        drop(waiting);
        self.changed.notify_one();
    }

    /// The far end asked for no more: what waits now is written, and what is given from
    /// here on waits for [`take_all`](Self::take_all).
    pub fn hold(&self) {
        let mut waiting = poison::link(&self.waiting);
        let before = waiting.messages.len();
        waiting.still_written.get_or_insert(before);
        drop(waiting);
        self.changed.notify_one();
    }

    pub fn is_held(&self) -> bool {
        poison::link(&self.waiting).still_written.is_some()
    }

    /// Resolves once no message waits to be written.
    pub async fn is_written(&self) {
        loop {
            let mut emptied = std::pin::pin!(self.emptied.notified());
            emptied.as_mut().enable();
            if poison::link(&self.waiting).messages.is_empty() {
                return;
            }
            emptied.await;
        }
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
    /// once the link is ending and nothing waits, or it is held and what came before is
    /// written.
    pub async fn next(&self) -> Option<Turn> {
        loop {
            {
                let mut waiting = poison::link(&self.waiting);
                if std::mem::take(&mut waiting.pong) {
                    return Some(Turn::Pong);
                }
                while let Some((_, word)) = waiting.of_the_link.pop_front() {
                    if let Some(message) = word() {
                        return Some(Turn::OfTheLink(message));
                    }
                }
                if waiting.still_written == Some(0) {
                    return None;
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
            waiting.still_written = waiting.still_written.map(|still| still.saturating_sub(1));
            waiting.kept.extend(given.map(|given| (end, given)));
        }
        waiting.forget(acknowledged);
        if waiting.messages.is_empty() {
            self.emptied.notify_waiters();
        }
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
        self.emptied.notify_waiters();
        std::mem::take(&mut waiting.messages).into()
    }
}

#[cfg(test)]
#[path = "outbox_tests.rs"]
mod tests;
