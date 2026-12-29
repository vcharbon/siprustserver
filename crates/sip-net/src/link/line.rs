//! One link as an end holds it: messages read off its connection and written on it, and
//! the connection that takes over where one broke.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Duration;

use sip_message::stream::{StreamItem, StreamSplitter};
use sip_message::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::limits::LinkLimits;
use super::outbox::{About, Outbox};
use super::told::Told;
use crate::poison;
use crate::stream::{CloseReason, CountedStream};

/// The bytes one read takes at most.
const READ_BYTES: usize = 65_536;

/// The messages taken before the other tasks of the thread get their turn.
const PER_TURN: usize = 32;

/// One link, on one connection after the other.
pub(super) struct Line {
    /// Never used twice by one end, and never 0.
    pub serial: u32,
    /// Where its first connection came from or went to.
    pub far: SocketAddr,
    pub outbox: Outbox,
    /// Where an end that opens none takes the next connection of a line whose own broke.
    next: Mutex<Option<oneshot::Sender<Box<dyn CountedStream>>>>,
    /// Whether the far end was asked to send no more.
    asked: AtomicBool,
    /// Whether it then ended, all it sent being taken.
    has_all: AtomicBool,
}

/// How a connection of a line ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ended {
    pub reason: CloseReason,
    /// The far machine said so, and no message of it: another connection may resume the
    /// line.
    pub may_resume: bool,
}

impl Ended {
    fn for_good(reason: CloseReason) -> Self {
        Self { reason, may_resume: false }
    }

    fn by(error: &io::Error) -> Self {
        use io::ErrorKind::{HostUnreachable, NetworkUnreachable, TimedOut};
        let is_silent = matches!(error.kind(), TimedOut | HostUnreachable | NetworkUnreachable);
        Self { reason: CloseReason::Broken, may_resume: !is_silent }
    }
}

impl Line {
    pub fn new(serial: u32, far: SocketAddr, limits: &LinkLimits) -> Self {
        Self {
            serial,
            far,
            outbox: Outbox::new(limits.max_unwritten),
            next: Mutex::default(),
            asked: AtomicBool::default(),
            has_all: AtomicBool::default(),
        }
    }

    /// Asks the far end, by `message`, to send no more; once only.
    pub fn ask_for_no_more(&self, message: Bytes) {
        if !self.asked.swap(true, Relaxed) {
            self.outbox.say(About::Leaving, Box::new(|| Some(message)));
        }
    }

    /// Whether the far end was asked for no more and all it sent is taken.
    pub fn has_all(&self) -> bool {
        self.has_all.load(Relaxed)
    }

    /// Carries what `outbox` holds to the other end and hands `take` each message of
    /// it, the next being read once it is taken, until either ends; `unacknowledged` is
    /// what `stream` tells ([`CountedStream`](crate::stream::CountedStream)). A write that
    /// fails ends no read: what the other end sent before is taken first. Where that goes
    /// on, or the other end did not read, the line is over: `write_failed` is told, and
    /// the reads have as long as a write may take. An end that did not read is told that
    /// no more comes, so it ends the connection as soon as it reads on.
    ///
    /// Each half ends alone where one end asked for no more. The end that
    /// asked tells `has_all` once it read the other to its end, and writes until it is
    /// released. The other closes its half once it wrote what it was given before, and reads
    /// on for as long as `left_within`.
    pub async fn carry<S: AsyncRead + AsyncWrite + Unpin, T: Future<Output = ()>>(
        &self,
        (stream, unacknowledged): (S, fn(&S) -> Option<usize>),
        limits: &LinkLimits,
        take: impl FnMut(Bytes) -> T,
        (write_failed, has_all): (impl FnOnce(), impl FnOnce()),
    ) -> Ended {
        let stream = Told::new(stream, unacknowledged, self.outbox.acknowledged());
        let (reader, writer) = tokio::io::split(stream);
        let mut reading = std::pin::pin!(read(&self.outbox, reader, limits.max_message, take));
        let mut writing = std::pin::pin!(write(&self.outbox, limits.write_within, writer));
        let written = tokio::select! {
            biased;
            ended = &mut reading => {
                if ended.reason != CloseReason::PeerClosed || !self.asked.load(Relaxed) {
                    return ended;
                }
                self.has_all.store(true, Relaxed);
                has_all();
                return Ended::for_good(writing.await.reason);
            }
            ended = &mut writing => ended,
        };
        if written.reason == CloseReason::Released && self.outbox.is_held() {
            let read = timeout(limits.left_within, reading).await;
            return Ended::for_good(read.map_or(CloseReason::NotReading, |read| read.reason));
        }
        if written.may_resume {
            if let Ok(read) = timeout(limits.resumed_within, &mut reading).await {
                return Ended { may_resume: read.may_resume, ..written };
            }
        }
        write_failed();
        let _ = timeout(limits.write_within, reading).await;
        Ended::for_good(written.reason)
    }

    /// The connection that takes the line over, handed by [`resume`](Self::resume) from
    /// here on.
    pub fn next_connection(&self) -> oneshot::Receiver<Box<dyn CountedStream>> {
        let (hand, handed) = oneshot::channel();
        *poison::link(&self.next) = Some(hand);
        handed
    }

    /// Has the line go on over `stream`; gives it back where it waits for none.
    pub fn resume(&self, stream: Box<dyn CountedStream>) -> Result<(), Box<dyn CountedStream>> {
        match poison::link(&self.next).take() {
            Some(hand) => hand.send(stream),
            None => Err(stream),
        }
    }
}

async fn write(outbox: &Outbox, within: Duration, mut writer: impl AsyncWrite + Unpin) -> Ended {
    while let Some(turn) = outbox.next().await {
        match timeout(within, writer.write_all(turn.bytes())).await {
            Ok(Ok(())) => outbox.written(&turn),
            Ok(Err(error)) => return Ended::by(&error),
            Err(_) => {
                outbox.leave_written();
                let _ = timeout(within, writer.shutdown()).await;
                return Ended::for_good(CloseReason::NotReading);
            }
        }
    }
    let _ = timeout(within, writer.shutdown()).await;
    Ended::for_good(CloseReason::Released)
}

async fn read<T: Future<Output = ()>>(
    outbox: &Outbox,
    mut reader: impl AsyncRead + Unpin,
    max_message: usize,
    mut take: impl FnMut(Bytes) -> T,
) -> Ended {
    let mut splitter = StreamSplitter::new(max_message);
    let mut buf = vec![0_u8; READ_BYTES];
    let mut taken: usize = 0;
    loop {
        let read = match reader.read(&mut buf).await {
            Ok(0) if !splitter.mid_message() => {
                return Ended { reason: CloseReason::PeerClosed, may_resume: true }
            }
            Ok(0) => return Ended { reason: CloseReason::Broken, may_resume: true },
            Err(error) => return Ended::by(&error),
            Ok(read) => read,
        };
        splitter.push(buf.get(..read).unwrap_or_default());
        loop {
            match splitter.next_item() {
                Ok(Some(StreamItem::Message(message))) => take(message).await,
                Ok(Some(StreamItem::Ping)) => outbox.answer_ping(),
                Ok(None) => break,
                Err(_) => return Ended::for_good(CloseReason::Framing),
            }
            taken = taken.saturating_add(1);
            if taken >= PER_TURN {
                taken = 0;
                tokio::task::yield_now().await;
            }
        }
    }
}

#[cfg(test)]
#[path = "line_tests.rs"]
mod tests;
