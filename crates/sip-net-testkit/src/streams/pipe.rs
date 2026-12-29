//! One way of a simulated connection: what one end writes and the other reads.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::sync::Notify;
use tokio::time::Instant;

/// The bytes a way holds, in flight and unread together, before its writer
/// waits, unless the network says otherwise: a TCP window.
pub(super) const WINDOW: usize = 65_536;

/// What crosses a way, in order.
#[derive(Debug)]
enum Piece {
    Bytes(Vec<u8>),
    /// The writer says no more (FIN).
    End,
    /// The writer's kernel knows the connection no more (RST).
    Abort,
}

#[derive(Debug, Default)]
struct State {
    /// What was written and has not arrived, each piece with the instant it
    /// does.
    in_flight: VecDeque<(Instant, Piece)>,
    arrived: VecDeque<u8>,
    /// The bytes that take up the window.
    held: usize,
    /// What was written and is not acknowledged, each piece with the instant it
    /// is, `None` for never.
    unacknowledged: VecDeque<(Option<Instant>, usize)>,
    /// How long a piece written takes to arrive.
    transit: Duration,
    /// The pieces a reader has still to see.
    awaited: i64,
    /// The writer's end was sent.
    finished: bool,
    /// It arrived.
    ended: bool,
    /// A reset arrived: the reader reads it once it read all that had arrived.
    aborted: bool,
    /// Nobody reads any more: what arrives is not acknowledged.
    reader_gone: bool,
    /// Its writer, and its reader, gave the connection up as dead: that end
    /// alone.
    dead_to_writer: bool,
    dead_to_reader: bool,
    /// Nothing written arrives.
    silent: bool,
    /// What its reader's kernel answers goes to a machine that knows nothing of it: a reset
    /// follows whatever arrives, and the writer never learns.
    is_answered_elsewhere: bool,
    /// The bytes ever written.
    written: u64,
    /// How often its reader made room.
    drained: u64,
    /// Pieces arrive as they are written.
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
            match self.in_flight.pop_front() {
                Some((_, Piece::Bytes(bytes))) => self.arrived.extend(bytes),
                Some((_, Piece::End)) => self.ended = true,
                Some((_, Piece::Abort)) => self.aborted = true,
                None => {}
            }
        }
    }

    /// When the first bytes in flight arrive.
    fn next_bytes(&self) -> Option<Instant> {
        let bytes =
            |(due, piece): &(Instant, Piece)| matches!(piece, Piece::Bytes(_)).then_some(*due);
        self.in_flight.iter().find_map(bytes)
    }

    /// Whether the reader has nothing more to see of what was written.
    fn is_read(&self) -> bool {
        self.arrived.is_empty() && self.next_bytes().is_none()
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

    fn crossing(&self) -> Duration {
        if self.at_once {
            Duration::ZERO
        } else {
            self.transit
        }
    }

    /// When a piece written at `at` arrives: after those before it.
    fn arrives(&self, at: Instant) -> Instant {
        let due = at + self.crossing();
        self.in_flight.back().map_or(due, |(last, _)| due.max(*last))
    }

    /// When the reset that answers what arrives at `due` is back at its reader, where that
    /// goes to another machine.
    fn answered_elsewhere(&self, due: Instant) -> Option<Instant> {
        self.is_answered_elsewhere.then(|| due + self.transit * 2)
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
    /// Told once the end or a reset arrived.
    over: Notify,
    /// The pieces every way of the network has still to show a reader.
    awaited: Arc<AtomicI64>,
}

/// What became of a write.
pub(super) enum Written {
    Taken(usize),
    /// Taken, and nobody reads there: a reset leaves the far end at this
    /// instant.
    Bounced(usize, Instant),
    NoRoom,
}

/// What a reader that left did not take.
#[derive(Default)]
pub(super) struct Unread {
    /// Something had arrived.
    pub arrived: bool,
    /// When the first bytes on their way arrive at nobody.
    pub in_flight: Option<Instant>,
}

/// How far its writer got, for a later look.
#[derive(Clone, Copy)]
pub(super) struct Progress {
    written: u64,
    drained: u64,
}

impl Pipe {
    pub fn new(
        transit: Duration,
        window: usize,
        draws: Option<u64>,
        awaited: Arc<AtomicI64>,
    ) -> Self {
        let state = Mutex::new(State { draws, transit, ..State::default() });
        Self { state, window, over: Notify::new(), awaited }
    }

    fn await_one_more(&self, state: &mut State) {
        state.awaited += 1;
        self.awaited.fetch_add(1, Ordering::Relaxed);
    }

    fn await_none_once_read(&self, state: &mut State) {
        if state.is_read() {
            self.awaited.fetch_sub(std::mem::take(&mut state.awaited), Ordering::Relaxed);
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether pieces written from now on arrive at once, or after the transit.
    pub fn arrive_at_once(&self, at_once: bool) {
        self.lock().at_once = at_once;
    }

    /// Pieces written from now on take `transit`.
    pub fn delay(&self, transit: Duration) {
        self.lock().transit = transit;
    }

    /// The bytes written and not acknowledged, whether it failed or not.
    pub fn unacknowledged(&self) -> usize {
        let mut state = self.lock();
        state.acknowledge();
        state.unacknowledged.iter().map(|(_, bytes)| bytes).sum()
    }

    /// The network breaks it: what is in flight is lost, and the reader's end
    /// is told at once.
    pub fn reset(&self) {
        let mut state = self.lock();
        state.lose_in_flight();
        state.aborted = true;
        self.await_none_once_read(&mut state);
        state.wake();
        self.over.notify_waiters();
    }

    pub fn stall(&self) {
        let mut state = self.lock();
        state.silent = true;
        state.lose_in_flight();
        self.await_none_once_read(&mut state);
    }

    /// Its writer's machine lost the address: what it still writes arrives, and is answered
    /// to another machine.
    pub fn is_answered_elsewhere_from_now(&self) {
        let mut state = self.lock();
        state.acknowledge();
        state.unacknowledged.iter_mut().for_each(|(due, _)| *due = None);
        state.is_answered_elsewhere = true;
    }

    /// Waits until its reader's end was told that the connection is over.
    pub async fn until_over(&self) {
        loop {
            let mut told = std::pin::pin!(self.over.notified());
            told.as_mut().enable();
            {
                let state = self.lock();
                if state.ended || state.aborted {
                    return;
                }
            }
            told.await;
        }
    }

    /// Whether a reset reached the reader's end.
    pub fn is_aborted(&self) -> bool {
        let mut state = self.lock();
        state.land();
        state.aborted
    }

    /// Whether its writer gave the connection up.
    pub fn is_dead_to_writer(&self) -> bool {
        self.lock().dead_to_writer
    }

    pub fn give_up_writing(&self) {
        let mut state = self.lock();
        state.dead_to_writer = true;
        state.wake();
    }

    /// The reader's end gave the connection up: it still reads what had arrived.
    pub fn give_up_reading(&self) -> Unread {
        let unread = self.leave();
        let mut state = self.lock();
        state.dead_to_reader = true;
        state.wake();
        unread
    }

    /// Nobody reads what arrives from now on.
    pub fn leave(&self) -> Unread {
        let mut state = self.lock();
        state.land();
        state.acknowledge();
        let in_flight = state.next_bytes();
        let bytes = |(_, piece): &&(Instant, Piece)| matches!(piece, Piece::Bytes(_));
        let lost = state.in_flight.iter().filter(bytes).count();
        state.unacknowledged.iter_mut().rev().take(lost).for_each(|(due, _)| *due = None);
        state.in_flight.clear();
        state.reader_gone = true;
        self.await_none_once_read(&mut state);
        Unread { arrived: !state.arrived.is_empty(), in_flight }
    }

    /// Its reader is dropped.
    pub fn drop_reader(&self) -> Unread {
        let unread = self.leave();
        let mut state = self.lock();
        state.arrived.clear();
        self.await_none_once_read(&mut state);
        unread
    }

    /// The writer says no more, behind what it wrote.
    pub fn finish(self: &Arc<Self>) {
        let already = std::mem::replace(&mut self.lock().finished, true);
        if !already {
            self.send(Piece::End, Instant::now(), None);
        }
    }

    /// The writer's kernel resets the connection at `at`, behind what it wrote.
    /// Whoever waits for room on `other`, the way back, is told too.
    pub fn abort(self: &Arc<Self>, at: Instant, other: &Arc<Pipe>) {
        self.send(Piece::Abort, at, Some(other.clone()));
    }

    fn send(self: &Arc<Self>, piece: Piece, at: Instant, tell: Option<Arc<Pipe>>) {
        let mut state = self.lock();
        if state.silent || state.reader_gone {
            return;
        }
        let due = state.arrives(at);
        let resets = matches!(piece, Piece::End).then(|| state.answered_elsewhere(due)).flatten();
        state.in_flight.push_back((due, piece));
        drop(state);
        self.wake_at(due, tell);
        self.reset_at(resets);
    }

    /// A reset arrives at `at`, whoever's.
    fn reset_at(self: &Arc<Self>, at: Option<Instant>) {
        let (Some(at), Ok(runtime)) = (at, tokio::runtime::Handle::try_current()) else { return };
        let pipe = self.clone();
        drop(runtime.spawn(async move {
            tokio::time::sleep_until(at).await;
            let mut state = pipe.lock();
            state.aborted = true;
            state.wake();
            pipe.over.notify_waiters();
        }));
    }

    /// Lets what arrives at `due` be seen, by the writer of `tell` too.
    fn wake_at(self: &Arc<Self>, due: Instant, tell: Option<Arc<Pipe>>) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let pipe = self.clone();
        drop(runtime.spawn(async move {
            tokio::time::sleep_until(due).await;
            let mut state = pipe.lock();
            state.land();
            state.reader.take().into_iter().for_each(Waker::wake);
            if state.ended || state.aborted {
                pipe.over.notify_waiters();
            }
            drop(state);
            if let Some(tell) = tell {
                tell.lock().writer.take().into_iter().for_each(Waker::wake);
            }
        }));
    }

    pub fn write(self: &Arc<Self>, cx: &Context<'_>, bytes: &[u8]) -> Written {
        let mut state = self.lock();
        let taken = bytes.len().min(self.window.saturating_sub(state.held));
        if taken == 0 && !bytes.is_empty() {
            state.writer = Some(cx.waker().clone());
            return Written::NoRoom;
        }
        state.held += taken;
        state.written += u64::try_from(taken).unwrap_or(0);
        if state.silent {
            state.unacknowledged.push_back((None, taken));
            return Written::Taken(taken);
        }
        let due = state.arrives(Instant::now());
        if state.reader_gone {
            state.unacknowledged.push_back((None, taken));
            return Written::Bounced(taken, due);
        }
        let resets = state.answered_elsewhere(due);
        let acknowledged = resets.is_none().then(|| due + state.crossing());
        state.unacknowledged.push_back((acknowledged, taken));
        state.in_flight.push_back((due, Piece::Bytes(bytes[..taken].to_vec())));
        self.await_one_more(&mut state);
        if state.at_once {
            state.reader.take().into_iter().for_each(Waker::wake);
        } else {
            drop(state);
            self.wake_at(due, None);
        }
        self.reset_at(resets);
        Written::Taken(taken)
    }

    pub fn progress(&self) -> Progress {
        let state = self.lock();
        Progress { written: state.written, drained: state.drained }
    }

    /// Whether all that was written by `then` is acknowledged.
    pub fn has_acknowledged(&self, then: Progress) -> bool {
        let mut state = self.lock();
        state.acknowledge();
        state.acknowledged() >= then.written
    }

    /// Whether its reader made room since `then`.
    pub fn has_drained(&self, then: Progress) -> bool {
        self.lock().drained > then.drained
    }

    pub fn read(&self, cx: &Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut state = self.lock();
        state.land();
        if state.arrived.is_empty() {
            if state.dead_to_reader {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            if state.aborted {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            if state.ended {
                return Poll::Ready(Ok(()));
            }
            state.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let taken = state.cut().min(state.arrived.len()).min(buf.remaining());
        let bytes: Vec<u8> = state.arrived.drain(..taken).collect();
        state.held = state.held.saturating_sub(taken);
        state.drained += 1;
        self.await_none_once_read(&mut state);
        buf.put_slice(&bytes);
        state.writer.take().into_iter().for_each(Waker::wake);
        Poll::Ready(Ok(()))
    }
}
