//! A served connection's phase as its head and idle deadlines read it
//! ([`ServerLimits::head`], [`ServerLimits::idle`]), and the stream that
//! moves it from idle to a head on the first byte read.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::{Refusal, ServerLimits};

/// Where a connection is between requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// No request: from its accept, or from an answer, to a head's first byte.
    Idle,
    /// A head begun and not read in full.
    Head,
    /// A request handed on: its body read under its own deadline, then its
    /// answer.
    Busy,
}

impl Phase {
    fn code(self) -> u64 {
        match self {
            Self::Idle => 0,
            Self::Head => 1,
            Self::Busy => 2,
        }
    }

    fn of(code: u64) -> Self {
        match code & 0b11 {
            0 => Self::Idle,
            1 => Self::Head,
            _ => Self::Busy,
        }
    }
}

/// One connection's phase and when it began, in one word: the microseconds
/// since `base` above two bits of the phase.
pub(crate) struct Watch {
    base: Instant,
    state: AtomicU64,
    changed: Notify,
}

impl Watch {
    /// A connection accepted now: idle.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self { base: Instant::now(), state: AtomicU64::new(0), changed: Notify::new() })
    }

    /// The connection is in `phase` from now.
    pub(crate) fn enter(&self, phase: Phase) {
        let micros = u64::try_from(self.base.elapsed().as_micros()).unwrap_or(u64::MAX >> 2);
        self.state.store((micros.min(u64::MAX >> 2) << 2) | phase.code(), Ordering::SeqCst);
        self.changed.notify_one();
    }

    fn read(&self) -> (Phase, Instant) {
        let word = self.state.load(Ordering::SeqCst);
        (Phase::of(word), self.base + Duration::from_micros(word >> 2))
    }

    /// A byte read: an idle connection has begun a head.
    fn heard(&self) {
        if self.read().0 == Phase::Idle {
            self.enter(Phase::Head);
        }
    }

    fn deadline(&self, limits: &ServerLimits) -> Option<(Instant, Refusal)> {
        let (phase, since) = self.read();
        match phase {
            Phase::Idle => limits.idle.map(|d| (since + d, Refusal::Idle)),
            Phase::Head => limits.head.map(|d| (since + d, Refusal::HeadDeadline)),
            Phase::Busy => None,
        }
    }

    /// Resolves with the refusal of the first deadline of `limits` the
    /// connection passes, its phase followed as it changes.
    pub(crate) async fn passed(&self, limits: &ServerLimits) -> Refusal {
        loop {
            let changed = self.changed.notified();
            match self.deadline(limits) {
                Some((at, why)) if at <= Instant::now() => return why,
                Some((at, _)) => {
                    tokio::select! {
                        () = changed => {}
                        () = tokio::time::sleep_until(at) => {}
                    }
                }
                None => changed.await,
            }
        }
    }
}

/// A stream whose reads tell its [`Watch`] when a head begins.
pub(crate) struct Watched<S> {
    inner: S,
    watch: Arc<Watch>,
}

impl<S> Watched<S> {
    pub(crate) fn new(inner: S, watch: Arc<Watch>) -> Self {
        Self { inner, watch }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(polled, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.watch.heard();
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
