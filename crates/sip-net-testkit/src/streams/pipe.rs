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
    /// What was written and is not acknowledged, each piece with the instant it
    /// is, `None` for never.
    unacknowledged: VecDeque<(Option<Instant>, usize)>,
    /// How long bytes written take to arrive.
    transit: Duration,
    /// The pieces a reader has still to see.
    awaited: i64,
    /// The writer is gone: its reader ends once all has arrived.
    finished: bool,
    /// The reader is gone.
    unread: bool,
    /// Nothing more is written, and its reader reads an error once it read all
    /// that arrives.
    broken: bool,
    /// Its writer, and its reader, gave the connection up as dead: that end
    /// alone.
    dead_to_writer: bool,
    dead_to_reader: bool,
    silent: bool,
    /// The bytes ever written.
    written: u64,
    /// How often its reader made room.
    drained: u64,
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

    /// Count what is acknowledged by now.
    fn acknowledge(&mut self) {
        let now = Instant::now();
        while self.unacknowledged.front().is_some_and(|(due, _)| due.is_some_and(|due| due <= now))
        {
            self.unacknowledged.pop_front();
        }
    }

    /// The bytes ever acknowledged.
    fn acknowledged(&self) -> u64 {
        let waiting: usize = self.unacknowledged.iter().map(|(_, bytes)| bytes).sum();
        self.written.saturating_sub(u64::try_from(waiting).unwrap_or(0))
    }

    /// Lose what is on its way, the acknowledgements of what arrived included.
    fn lose_in_flight(&mut self) {
        self.land();
        self.acknowledge();
        self.unacknowledged.iter_mut().for_each(|(due, _)| *due = None);
        self.in_flight.clear();
        self.held = self.arrived.len();
    }

    /// When a byte written now arrives: after those before it.
    fn arrives(&self) -> Instant {
        let transit = if self.at_once { Duration::ZERO } else { self.transit };
        let due = Instant::now() + transit;
        self.in_flight.back().map_or(due, |(last, _)| due.max(*last))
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
        Self { state: Mutex::new(State { draws, transit, ..State::default() }), window, awaited }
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

    /// Bytes written from now on take `transit`.
    pub fn delay(&self, transit: Duration) {
        self.lock().transit = transit;
    }

    /// The bytes written and not acknowledged, whether it failed or not.
    pub fn unacknowledged(&self) -> usize {
        let mut state = self.lock();
        state.acknowledge();
        state.unacknowledged.iter().map(|(_, bytes)| bytes).sum()
    }

    /// The network breaks it: what is in flight is lost.
    pub fn reset(&self) {
        let mut state = self.lock();
        state.lose_in_flight();
        state.broken = true;
        if state.arrived.is_empty() {
            self.await_none(&mut state);
        }
        state.wake();
    }

    /// Its writer breaks it, behind what it wrote.
    fn abort(&self) {
        let mut state = self.lock();
        state.broken = true;
        state.wake();
    }

    pub fn stall(&self) {
        let mut state = self.lock();
        state.silent = true;
        state.lose_in_flight();
        if state.arrived.is_empty() {
            self.await_none(&mut state);
        }
    }

    /// Lets the writer's end or last bytes be seen once they arrive, at `due`.
    fn wake_reader_at(self: &Arc<Self>, due: Instant) {
        let pipe = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(due).await;
            let mut state = pipe.lock();
            state.land();
            state.reader.take().into_iter().for_each(Waker::wake);
        });
    }

    fn write(self: &Arc<Self>, cx: &Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let mut state = self.lock();
        if state.dead_to_writer {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        if state.broken || state.unread {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let taken = bytes.len().min(self.window.saturating_sub(state.held));
        if taken == 0 && !bytes.is_empty() {
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        state.held += taken;
        state.written += u64::try_from(taken).unwrap_or(0);
        if state.silent {
            state.unacknowledged.push_back((None, taken));
            return Poll::Ready(Ok(taken));
        }
        let due = state.arrives();
        let back = if state.at_once { Duration::ZERO } else { state.transit };
        state.unacknowledged.push_back((Some(due + back), taken));
        state.in_flight.push_back((due, bytes[..taken].to_vec()));
        self.await_one_more(&mut state);
        if state.at_once {
            state.reader.take().into_iter().for_each(Waker::wake);
        } else {
            drop(state);
            self.wake_reader_at(due);
        }
        Poll::Ready(Ok(taken))
    }

    fn read(&self, cx: &Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut state = self.lock();
        state.land();
        if state.arrived.is_empty() {
            if state.dead_to_reader {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            if state.broken && state.in_flight.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            if state.finished && state.in_flight.is_empty() && !state.silent {
                return Poll::Ready(Ok(()));
            }
            state.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let taken = state.cut().min(state.arrived.len()).min(buf.remaining());
        let bytes: Vec<u8> = state.arrived.drain(..taken).collect();
        state.held -= taken;
        state.drained += 1;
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
/// its peer reads an error after what had arrived, as over TCP.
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

    fn finish(&self) {
        let mut state = self.writes.lock();
        let already = std::mem::replace(&mut state.finished, true);
        let due = state.arrives();
        drop(state);
        if !already && tokio::runtime::Handle::try_current().is_ok() {
            self.writes.wake_reader_at(due);
        }
    }

    /// Give the connection up at its limit from now, unless by then `served`
    /// holds of the way it writes.
    fn give_up_unless(&self, served: impl Fn(&mut State) -> bool + Send + 'static) {
        let Some(within) = self.within else { return };
        let (reads, writes) = (Arc::downgrade(&self.reads), Arc::downgrade(&self.writes));
        tokio::spawn(async move {
            tokio::time::sleep(within).await;
            let (Some(reads), Some(writes)) = (reads.upgrade(), writes.upgrade()) else { return };
            let mut state = writes.lock();
            state.acknowledge();
            if served(&mut state) {
                return;
            }
            state.dead_to_writer = true;
            state.wake();
            drop(state);
            let mut state = reads.lock();
            state.dead_to_reader = true;
            state.wake();
        });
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
            self.reads.abort();
        }
        let written = self.writes.write(cx, buf);
        if self.within.is_none() {
            return written;
        }
        let state = self.writes.lock();
        let (count, drained) = (state.written, state.drained);
        drop(state);
        match written {
            Poll::Ready(Ok(_)) => self.give_up_unless(move |s| s.acknowledged() >= count),
            Poll::Pending => self.give_up_unless(move |s| s.drained > drained),
            Poll::Ready(Err(_)) => {}
        }
        written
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
            self.writes.abort();
        }
    }
}
