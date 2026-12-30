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

/// One message to write.
#[derive(Debug, Clone)]
pub(super) struct Given {
    pub message: Bytes,
    /// Whether another proxy could not send it: nobody else is asked then.
    pub is_handed: bool,
}

impl From<Bytes> for Given {
    fn from(message: Bytes) -> Self {
        Self { message, is_handed: false }
    }
}

#[derive(Debug, Default)]
struct Waiting {
    messages: VecDeque<Given>,
    /// The message the writer holds, not wholly written.
    in_hand: Option<Given>,
    /// Whether a keepalive waits for its answer: one answers them all.
    pong: bool,
    /// The bytes of `messages`, of the answer and of what the writer holds.
    bytes: usize,
    /// Whether the connection is open: until then a message past the bound is
    /// refused alone.
    opened: bool,
    /// What was written while nothing came from the peer, `max_bytes` at most,
    /// kept where the peer may yet refuse the connection.
    unheard: Option<Unheard>,
    ending: Option<Ending>,
    is_gone: bool,
    /// It never opened, no place having answered.
    is_unanswered: bool,
}

#[derive(Debug, Default)]
struct Unheard {
    messages: Vec<Given>,
    bytes: usize,
}

impl Unheard {
    fn keep(&mut self, given: &Given, max_bytes: usize) {
        let bytes = self.bytes.saturating_add(given.message.len());
        if bytes <= max_bytes {
            self.bytes = bytes;
            self.messages.push(given.clone());
        }
    }
}

/// Why a message was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The bound is reached: an open connection is cut.
    Full,
    /// The connection is ending.
    Ending,
    /// No connection serves the address, and none may be opened there.
    Unserved,
}

#[derive(Debug)]
pub(crate) struct Outbox {
    waiting: Mutex<Waiting>,
    /// Woken for the writer, the one task that takes messages.
    changed: Notify,
    /// Woken for the connection's task, the one that waits for a cut.
    cut: Notify,
    /// Woken for that task when the connection begins to end.
    ended: Notify,
    /// Woken for whoever waits for the connection to be gone.
    gone: Notify,
    max_bytes: usize,
}

impl Outbox {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            waiting: Mutex::default(),
            changed: Notify::new(),
            cut: Notify::new(),
            ended: Notify::new(),
            gone: Notify::new(),
            max_bytes,
        }
    }

    /// Opens it, unless it was [cut](Self::cut_unopened) before: `false` then.
    pub fn open(&self) -> bool {
        let mut waiting = poison::outbox(&self.waiting);
        waiting.opened |= !matches!(waiting.ending, Some(Ending::Cut(_)));
        waiting.opened
    }

    /// Ends one that is not open yet, at once: what waits stays to be [taken](Self::take_waiting).
    pub fn cut_unopened(&self) {
        let mut waiting = poison::outbox(&self.waiting);
        if waiting.opened {
            return;
        }
        waiting.ending = Some(Ending::Cut(CloseReason::Released));
        drop(waiting);
        self.cut.notify_one();
    }

    pub fn is_open(&self) -> bool {
        poison::outbox(&self.waiting).opened
    }

    /// Keeps what is written from here on until the peer is [`heard`](Self::heard).
    pub fn keep_until_heard(&self) {
        poison::outbox(&self.waiting).unheard = Some(Unheard::default());
    }

    pub fn heard(&self) {
        poison::outbox(&self.waiting).unheard = None;
    }

    pub fn is_unheard(&self) -> bool {
        poison::outbox(&self.waiting).unheard.is_some()
    }

    /// Every message its peer, never heard, had no part of: written or not, the
    /// oldest first. None where it was heard.
    pub fn take_unheard(&self) -> Vec<Given> {
        let mut waiting = poison::outbox(&self.waiting);
        let Some(unheard) = waiting.unheard.take() else { return Vec::new() };
        waiting.in_hand = None;
        waiting.bytes = 0;
        let rest = std::mem::take(&mut waiting.messages);
        unheard.messages.into_iter().chain(rest).collect()
    }

    pub fn push(&self, given: Given) -> Result<(), Refused> {
        let mut waiting = poison::outbox(&self.waiting);
        if waiting.ending.is_some() {
            return Err(Refused::Ending);
        }
        let bytes = waiting.bytes.saturating_add(given.message.len());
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
        waiting.messages.push_back(given);
        drop(waiting);
        self.changed.notify_one();
        Ok(())
    }

    /// Takes `given` where an open connection has room for it, and gives it back
    /// where not: the connection goes on either way.
    pub fn push_within(&self, given: Given) -> Result<(), Given> {
        let mut waiting = poison::outbox(&self.waiting);
        let bytes = waiting.bytes.saturating_add(given.message.len());
        if waiting.ending.is_some() || bytes > self.max_bytes {
            return Err(given);
        }
        waiting.bytes = bytes;
        waiting.messages.push_back(given);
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

    /// [`finish`](Self::finish) one that never opened, `is_unanswered` where nobody answered.
    pub fn give_up(&self, is_unanswered: bool) {
        poison::outbox(&self.waiting).is_unanswered = is_unanswered;
        self.finish();
    }

    /// Whether it never opened, nobody having answered.
    pub fn is_unanswered(&self) -> bool {
        poison::outbox(&self.waiting).is_unanswered
    }

    pub fn is_ending(&self) -> bool {
        poison::outbox(&self.waiting).ending.is_some()
    }

    /// The messages not wholly written.
    pub fn unwritten(&self) -> usize {
        let waiting = poison::outbox(&self.waiting);
        waiting.messages.len().saturating_add(usize::from(waiting.in_hand.is_some()))
    }

    /// Every message that waits, the oldest first; none waits after.
    pub fn take_waiting(&self) -> VecDeque<Given> {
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
                if let Some(given) = waiting.messages.pop_front() {
                    waiting.in_hand = Some(given.clone());
                    if let Some(unheard) = waiting.unheard.as_mut() {
                        unheard.keep(&given, self.max_bytes);
                    }
                    return Some(given.message);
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
        waiting.in_hand = None;
    }

    /// Waits until the connection begins to end.
    pub async fn until_ending(&self) {
        while !self.is_ending() {
            self.ended.notified().await;
        }
    }

    /// The connection is no more.
    pub fn leave(&self) {
        poison::outbox(&self.waiting).is_gone = true;
        self.gone.notify_waiters();
    }

    /// Waits until the connection is no more.
    pub async fn until_gone(&self) {
        loop {
            let mut told = std::pin::pin!(self.gone.notified());
            told.as_mut().enable();
            if poison::outbox(&self.waiting).is_gone {
                return;
            }
            told.await;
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
