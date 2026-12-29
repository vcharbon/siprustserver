//! The two ends of a simulated connection, each made of its two ways.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use sip_net::stream::CountedStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use super::pipe::{Pipe, Progress, Unread, Written};

/// One end of a connection. What it does reaches its peer one transit later, or
/// never on a silent network: dropped, its peer reads the end of the stream;
/// dropped on bytes it did not read, or written to once dropped, its peer reads
/// a reset after what had arrived. Until that reset is back, the peer's writes
/// are taken, and never acknowledged.
pub(super) struct SimStream {
    reads: Arc<Pipe>,
    writes: Arc<Pipe>,
    /// How long it waits for an acknowledgement, or for room, before it gives
    /// the connection up; for ever where `None`.
    within: Option<Duration>,
}

impl SimStream {
    pub fn new(reads: Arc<Pipe>, writes: Arc<Pipe>, within: Option<Duration>) -> Self {
        Self { reads, writes, within }
    }

    /// Give the connection up at its limit from now, unless by then `served`
    /// holds of the way it writes or a reset told it more.
    fn give_up_unless(&self, served: fn(&Pipe, Progress) -> bool) {
        let Some(within) = self.within else { return };
        let then = self.writes.progress();
        let (reads, writes) = (Arc::downgrade(&self.reads), Arc::downgrade(&self.writes));
        tokio::spawn(async move {
            tokio::time::sleep(within).await;
            let (Some(reads), Some(writes)) = (reads.upgrade(), writes.upgrade()) else { return };
            if reads.is_aborted() || writes.is_dead_to_writer() || served(&writes, then) {
                return;
            }
            writes.give_up_writing();
            if let Unread { in_flight: Some(due), .. } = reads.give_up_reading() {
                writes.abort(due, &reads);
            }
        });
    }

    fn refusal(&self) -> Option<io::Error> {
        if self.writes.is_dead_to_writer() {
            return Some(io::ErrorKind::TimedOut.into());
        }
        self.reads.is_aborted().then(|| io::ErrorKind::BrokenPipe.into())
    }
}

impl CountedStream for SimStream {
    fn unacknowledged(&self) -> Option<usize> {
        Some(self.writes.unacknowledged())
    }
}

impl AsyncRead for SimStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.reads.read(cx, buf)
    }
}

impl AsyncWrite for SimStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(refusal) = self.refusal() {
            return Poll::Ready(Err(refusal));
        }
        match self.writes.write(cx, buf) {
            Written::Taken(taken) => {
                self.give_up_unless(Pipe::has_acknowledged);
                Poll::Ready(Ok(taken))
            }
            Written::Bounced(taken, at) => {
                self.give_up_unless(Pipe::has_acknowledged);
                self.reads.abort(at, &self.writes);
                Poll::Ready(Ok(taken))
            }
            Written::NoRoom => {
                self.give_up_unless(Pipe::has_drained);
                self.refusal().map_or(Poll::Pending, |refusal| Poll::Ready(Err(refusal)))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writes.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for SimStream {
    fn drop(&mut self) {
        let unread = self.reads.drop_reader();
        if self.writes.is_dead_to_writer() {
            return;
        }
        if unread.arrived {
            self.writes.abort(Instant::now(), &self.reads);
            return;
        }
        self.writes.finish();
        if let Some(due) = unread.in_flight {
            self.writes.abort(due, &self.reads);
        }
    }
}
