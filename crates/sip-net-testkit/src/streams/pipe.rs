//! One way of a simulated connection, and the two ends made of two of them.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

/// The bytes a way holds, in flight and unread together, before its writer
/// waits, unless the network says otherwise: a TCP window.
pub(super) const WINDOW: usize = 65_536;

#[derive(Debug, Default)]
struct State {
    /// What was written and has not arrived, each piece with the instant it
    /// does.
    in_flight: VecDeque<(Instant, Vec<u8>)>,
    arrived: VecDeque<u8>,
    /// The bytes of both.
    held: usize,
    /// The pieces a reader has still to see.
    awaited: i64,
    /// The writer is gone: its reader ends once all has arrived.
    finished: bool,
    /// The reader is gone.
    unread: bool,
    broken: bool,
    silent: bool,
    /// Bytes arrive as they are written.
    at_once: bool,
    /// The state of the draws that cut reads; `None` reads all.
    draws: Option<u64>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl State {
    fn wake(&mut self) {
        self.reader.take().into_iter().chain(self.writer.take()).for_each(Waker::wake);
    }

    fn land(&mut self) {
        let now = Instant::now();
        while self.in_flight.front().is_some_and(|(due, _)| *due <= now) {
            let landed = self.in_flight.pop_front().map(|(_, bytes)| bytes).unwrap_or_default();
            self.arrived.extend(landed);
        }
    }

    /// The most bytes the next read takes: a few, or up to a common segment.
    fn cut(&mut self) -> usize {
        let Some(state) = &mut self.draws else { return usize::MAX };
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mixed = (*state ^ (*state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let mixed = mixed ^ (mixed >> 27);
        let most = if mixed & 1 == 0 { 24 } else { 1_460 };
        usize::try_from((mixed >> 8) % most).unwrap_or(0) + 1
    }
}

/// The bytes one end writes and the other reads.
#[derive(Debug)]
pub(super) struct Pipe {
    state: Mutex<State>,
    transit: Duration,
    window: usize,
    /// The pieces every way of the network has still to show a reader.
    awaited: Arc<AtomicI64>,
}

impl Pipe {
    pub fn new(
        transit: Duration,
        window: usize,
        draws: Option<u64>,
        awaited: Arc<AtomicI64>,
    ) -> Self {
        Self { state: Mutex::new(State { draws, ..State::default() }), transit, window, awaited }
    }

    fn await_one_more(&self, state: &mut State) {
        state.awaited += 1;
        self.awaited.fetch_add(1, Ordering::Relaxed);
    }

    fn await_none(&self, state: &mut State) {
        self.awaited.fetch_sub(std::mem::take(&mut state.awaited), Ordering::Relaxed);
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether bytes written from now on arrive at once, or after the transit.
    pub fn arrive_at_once(&self, at_once: bool) {
        self.lock().at_once = at_once;
    }

    pub fn reset(&self) {
        let mut state = self.lock();
        state.broken = true;
        self.await_none(&mut state);
        state.wake();
    }

    pub fn stall(&self) {
        let mut state = self.lock();
        state.silent = true;
        state.in_flight.clear();
        state.held = state.arrived.len();
        if state.arrived.is_empty() {
            self.await_none(&mut state);
        }
    }

    /// Lets the writer's end or last bytes be seen one transit from now.
    fn wake_reader_on_arrival(self: &Arc<Self>) {
        let pipe = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(pipe.transit).await;
            let mut state = pipe.lock();
            state.land();
            state.reader.take().into_iter().for_each(Waker::wake);
        });
    }

    fn write(self: &Arc<Self>, cx: &Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let mut state = self.lock();
        if state.broken || state.unread {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let taken = bytes.len().min(self.window.saturating_sub(state.held));
        if taken == 0 && !bytes.is_empty() {
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        state.held += taken;
        if !state.silent {
            let transit = if state.at_once { Duration::ZERO } else { self.transit };
            state.in_flight.push_back((Instant::now() + transit, bytes[..taken].to_vec()));
            self.await_one_more(&mut state);
            if state.at_once {
                state.reader.take().into_iter().for_each(Waker::wake);
            } else {
                drop(state);
                self.wake_reader_on_arrival();
            }
        }
        Poll::Ready(Ok(taken))
    }

    fn read(&self, cx: &Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut state = self.lock();
        if state.broken {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        state.land();
        if state.arrived.is_empty() {
            if state.finished && state.in_flight.is_empty() && !state.silent {
                return Poll::Ready(Ok(()));
            }
            state.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let taken = state.cut().min(state.arrived.len()).min(buf.remaining());
        let bytes: Vec<u8> = state.arrived.drain(..taken).collect();
        state.held -= taken;
        if state.held == 0 {
            self.await_none(&mut state);
        }
        buf.put_slice(&bytes);
        state.writer.take().into_iter().for_each(Waker::wake);
        Poll::Ready(Ok(()))
    }
}

/// One end of a connection. Dropped, its peer reads the end of the stream one
/// transit later; dropped on bytes it did not read, or written to once dropped,
/// its peer reads an error and loses what it had not read, as over TCP.
pub(super) struct SimStream {
    reads: Arc<Pipe>,
    writes: Arc<Pipe>,
}

impl SimStream {
    pub fn new(reads: Arc<Pipe>, writes: Arc<Pipe>) -> Self {
        Self { reads, writes }
    }

    fn finish(&self) {
        let already = std::mem::replace(&mut self.writes.lock().finished, true);
        if !already && tokio::runtime::Handle::try_current().is_ok() {
            self.writes.wake_reader_on_arrival();
        }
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
        if self.writes.lock().unread {
            self.reads.reset();
        }
        self.writes.write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for SimStream {
    fn drop(&mut self) {
        self.finish();
        let mut state = self.reads.lock();
        state.unread = true;
        let ignored = !state.arrived.is_empty() || !state.in_flight.is_empty();
        self.reads.await_none(&mut state);
        state.wake();
        drop(state);
        if ignored {
            self.writes.reset();
        }
    }
}
