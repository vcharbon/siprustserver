//! A connection of a link that tells what its far machine has of what was written on it.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// `stream`, telling `acknowledged` at each write, done or not, and as it ends.
pub(super) struct Told<S> {
    stream: S,
    unacknowledged: fn(&S) -> Option<usize>,
    written: u64,
    acknowledged: Arc<AtomicU64>,
}

impl<S> Told<S> {
    pub fn new(
        stream: S,
        unacknowledged: fn(&S) -> Option<usize>,
        acknowledged: Arc<AtomicU64>,
    ) -> Self {
        Self { stream, unacknowledged, written: 0, acknowledged }
    }

    /// What was written counts as had where the stream does not tell.
    fn tell(&self) {
        let waiting = (self.unacknowledged)(&self.stream);
        let has = |waiting| self.written.saturating_sub(u64::try_from(waiting).unwrap_or(0));
        self.acknowledged.store(waiting.map_or(u64::MAX, has), Relaxed);
    }
}

impl<S> Drop for Told<S> {
    fn drop(&mut self) {
        self.tell();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Told<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Told<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let wrote = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(len)) = wrote {
            self.written = self.written.saturating_add(u64::try_from(len).unwrap_or(0));
        }
        self.tell();
        wrote
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
