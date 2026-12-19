//! Non-blocking, bounded, lossy stdout writer for lifecycle logs.
//!
//! A formatted line is handed to a bounded channel drained by one dedicated
//! writer thread. The returned [`LogWriterGuard`] drains and joins the thread
//! within [`EXIT_FLUSH_BOUND`], so a runner that holds it until exit loses no
//! line to shutdown while stdout is read, and a stdout that no longer reads
//! holds the exit that long at most: what is still queued then is dropped.
//!
//! **The pipeline is FIFO end to end.** Lines are written in emission order:
//! the bounded channel preserves order, the single writer thread drains it in
//! order, the shutdown sentinel queues BEHIND everything already sent, and the
//! post-sentinel sweep keeps the order of the lines that raced it. Overflow is
//! **tail-drop**: when the queue is full the line being shipped — the newest —
//! is dropped and `counters::LOG_LINES_DROPPED` bumped, and a line already
//! queued is never displaced or reordered to make room. A SIP task therefore
//! never blocks on stdout, and what does get written is a prefix of the truth
//! rather than a shuffle of it.

use std::io::{self, Write};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tracing_subscriber::fmt::MakeWriter;

use crate::counters;

/// Lines the writer queue holds before it starts dropping. Sized so a burst of
/// lifecycle logging rides through while a stalled stdout reader can never
/// retain unbounded memory.
const QUEUE_LINES: usize = 8192;

/// The most the guard's drop waits for the writer to flush and end.
pub const EXIT_FLUSH_BOUND: Duration = Duration::from_millis(500);

/// How often the guard's drop looks at the writer while it waits.
const EXIT_POLL: Duration = Duration::from_millis(1);

enum Msg {
    Line(Vec<u8>),
    Shutdown,
}

/// The `MakeWriter` the fmt layer emits through. Cloneable and cheap: every
/// event gets a fresh [`LineBuf`] that ships its bytes on drop.
#[derive(Clone)]
pub struct LossyStdout {
    tx: SyncSender<Msg>,
}

/// Drains the queue and joins the writer thread on drop, within
/// [`EXIT_FLUSH_BOUND`].
pub struct LogWriterGuard {
    tx: Option<SyncSender<Msg>>,
    handle: Option<JoinHandle<()>>,
}

/// Spawn the writer thread and return the `MakeWriter` plus its shutdown
/// guard; the OS refusing the thread is the error.
pub fn spawn() -> io::Result<(LossyStdout, LogWriterGuard)> {
    spawn_into(io::BufWriter::with_capacity(64 * 1024, io::stdout()), QUEUE_LINES)
}

/// [`spawn`] against an arbitrary sink and queue bound — the seam the FIFO and
/// tail-drop tests drive the REAL writer thread through.
pub(crate) fn spawn_into<W: Write + Send + 'static>(
    out: W,
    queue_lines: usize,
) -> io::Result<(LossyStdout, LogWriterGuard)> {
    let (tx, rx) = sync_channel::<Msg>(queue_lines);
    let handle = std::thread::Builder::new()
        .name("observe-log-writer".to_string())
        .spawn(move || drain_into(rx, out))?;
    Ok((LossyStdout { tx: tx.clone() }, LogWriterGuard { tx: Some(tx), handle: Some(handle) }))
}

/// Write every queued line to `out` until the sentinel or a disconnect, flushing
/// whenever the queue has gone quiet so an idle process shows its last line
/// immediately.
///
/// The quiet probe is a lookahead: the message it takes is carried into the next
/// iteration, never discarded — a queued line is written and the queued sentinel
/// ends the loop, whatever the arrival timing.
fn drain_into<W: Write>(rx: Receiver<Msg>, mut out: W) {
    let mut next = rx.recv().ok();
    while let Some(msg) = next.take() {
        let line = match msg {
            Msg::Line(line) => line,
            Msg::Shutdown => break,
        };
        let _ = out.write_all(&line);
        next = match rx.try_recv() {
            Ok(queued) => Some(queued),
            Err(_) => {
                let _ = out.flush();
                rx.recv().ok()
            }
        };
    }
    // Lines that raced the sentinel still belong to this process.
    while let Ok(Msg::Line(line)) = rx.try_recv() {
        let _ = out.write_all(&line);
    }
    let _ = out.flush();
}

impl Drop for LogWriterGuard {
    /// Queues the sentinel behind every line and joins the writer once it
    /// wrote them, both within [`EXIT_FLUSH_BOUND`]; a writer still held by
    /// its sink then is left to the process's exit.
    fn drop(&mut self) {
        #[expect(
            clippy::disallowed_methods,
            reason = "the exit's bound, on a thread of no runtime"
        )]
        let give_up = Instant::now() + EXIT_FLUSH_BOUND;
        let mut tx = self.tx.take();
        let Some(handle) = self.handle.take() else { return };
        let within = || {
            #[expect(
                clippy::disallowed_methods,
                reason = "the exit's bound, on a thread of no runtime"
            )]
            let now = Instant::now();
            now < give_up
        };
        while within() {
            if let Some(sender) = tx.take() {
                if let Err(TrySendError::Full(_)) = sender.try_send(Msg::Shutdown) {
                    tx = Some(sender);
                }
            }
            if handle.is_finished() {
                let _ = handle.join();
                return;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "the exit's poll of the writer, on a thread of no runtime"
            )]
            std::thread::sleep(EXIT_POLL);
        }
    }
}

/// One event's bytes, shipped to the writer thread when the fmt layer is done
/// with it.
pub struct LineBuf {
    buf: Vec<u8>,
    tx: SyncSender<Msg>,
}

impl Write for LineBuf {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.ship();
        Ok(())
    }
}

impl LineBuf {
    /// Hand this line to the writer thread, or tail-drop it: `try_send` refuses
    /// the NEWEST line when the queue is full and never displaces a queued one,
    /// so the written stream stays an ordered prefix of what was emitted.
    fn ship(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let line = std::mem::take(&mut self.buf);
        match self.tx.try_send(Msg::Line(line)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                counters::bump(&counters::LOG_LINES_DROPPED)
            }
        }
    }
}

impl Drop for LineBuf {
    fn drop(&mut self) {
        self.ship();
    }
}

impl<'a> MakeWriter<'a> for LossyStdout {
    type Writer = LineBuf;

    fn make_writer(&'a self) -> Self::Writer {
        // 256 B covers a typical lifecycle line without a second growth.
        LineBuf { buf: Vec::with_capacity(256), tx: self.tx.clone() }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::*;

    /// How long a test waits for the writer thread before calling it hung.
    const JOIN_TIMEOUT: Duration = Duration::from_secs(5);

    /// A `Write` sink the test reads once the writer thread has ended.
    #[derive(Clone)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Queue `msgs`, run [`drain_into`] on its own thread with the sender still
    /// alive, and return what it wrote. Panics rather than hangs if the thread
    /// never ends.
    fn drained(msgs: Vec<Msg>) -> Vec<u8> {
        let (tx, rx) = sync_channel::<Msg>(16);
        for m in msgs {
            tx.send(m).expect("queue fits the test burst");
        }
        let buf = SharedBuf(Arc::new(Mutex::new(Vec::new())));
        let sink = buf.clone();
        let (done_tx, done_rx) = sync_channel::<()>(1);
        let handle = std::thread::spawn(move || {
            drain_into(rx, sink);
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(JOIN_TIMEOUT)
            .expect("writer thread ends on the queued sentinel while a sender is still alive");
        handle.join().unwrap();
        drop(tx);
        let out = buf.0.lock().unwrap().clone();
        out
    }

    #[test]
    fn a_queued_burst_is_written_in_full_and_the_queued_sentinel_ends_the_thread() {
        let out = drained(vec![
            Msg::Line(b"one\n".to_vec()),
            Msg::Line(b"two\n".to_vec()),
            Msg::Line(b"three\n".to_vec()),
            Msg::Shutdown,
        ]);
        assert_eq!(String::from_utf8(out).unwrap(), "one\ntwo\nthree\n");
    }

    #[test]
    fn lines_queued_behind_the_sentinel_are_still_written() {
        let out = drained(vec![
            Msg::Line(b"before\n".to_vec()),
            Msg::Shutdown,
            Msg::Line(b"raced\n".to_vec()),
        ]);
        assert_eq!(String::from_utf8(out).unwrap(), "before\nraced\n");
    }

    #[test]
    fn dropping_the_guard_joins_the_spawned_writer() {
        let (done_tx, done_rx) = sync_channel::<()>(1);
        // The guard is dropped on another thread so a join that never returns
        // fails this test instead of hanging the lane.
        std::thread::spawn(move || {
            let (make, guard) = spawn().expect("the writer thread starts");
            drop(guard);
            // The `MakeWriter` outlives the guard, as it does in a real process
            // where the global subscriber owns it.
            drop(make);
            let _ = done_tx.send(());
        });
        done_rx.recv_timeout(JOIN_TIMEOUT).expect("guard drop joins the writer thread");
    }

    /// A sink whose every write holds its thread until the test ends: a
    /// stdout nobody reads.
    struct Stalled(Mutex<std::sync::mpsc::Receiver<()>>);

    impl Write for Stalled {
        fn write(&mut self, _data: &[u8]) -> io::Result<usize> {
            let _ = self.0.lock().unwrap().recv();
            Err(io::Error::other("the reader is gone"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A stdout that no longer reads, the queue full behind the line it
    /// holds: the guard's drop returns within half a second all the same, the
    /// queued lines dropped. Real threads and a real clock.
    #[test]
    fn a_stalled_stdout_holds_the_guards_drop_half_a_second_at_most() {
        let (_never, gate) = std::sync::mpsc::channel();
        let (make, guard) = spawn_into(Stalled(Mutex::new(gate)), 4).expect("the writer starts");
        for i in 0..8 {
            let mut w = make.make_writer();
            w.write_all(format!("line-{i}\n").as_bytes()).unwrap();
        }
        let (done_tx, done_rx) = sync_channel::<Duration>(1);
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            drop(guard);
            let _ = done_tx.send(started.elapsed());
        });
        let took = done_rx.recv_timeout(Duration::from_millis(900));
        assert!(took.is_ok_and(|took| took >= Duration::from_millis(500)), "{took:?}");
        drop(make);
    }

    #[test]
    fn the_spawned_writer_writes_a_burst_in_emission_order() {
        const LINES: usize = 200;
        let buf = SharedBuf(Arc::new(Mutex::new(Vec::new())));
        let sink = buf.clone();

        let (done_tx, done_rx) = sync_channel::<()>(1);
        // Shipping and the guard's join run off-thread so a writer that never
        // ends fails this test instead of hanging the lane.
        std::thread::spawn(move || {
            // A bound above the burst: this test is about ORDER, not loss.
            let (make, guard) = spawn_into(sink, LINES * 2).expect("the writer thread starts");
            for i in 0..LINES {
                let mut w = make.make_writer();
                w.write_all(format!("line-{i}\n").as_bytes()).unwrap();
            }
            drop(guard);
            drop(make);
            let _ = done_tx.send(());
        });
        done_rx.recv_timeout(JOIN_TIMEOUT).expect("the writer thread drains and joins");

        let written = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let expected: String = (0..LINES).map(|i| format!("line-{i}\n")).collect();
        assert_eq!(written, expected, "every emitted line is written exactly once, in order");
    }

    /// One test, because every part of it reads the same process-wide drop
    /// counter and the default lane runs tests concurrently.
    #[test]
    fn overflow_tail_drops_against_the_counter_without_reordering_the_queue() {
        const BOUND: usize = 4;
        const EMITTED: usize = 20;
        let before = counters::get(&counters::LOG_LINES_DROPPED);
        // A channel nobody drains: every send past the bound is a counted drop.
        let (tx, rx) = sync_channel::<Msg>(BOUND);
        let make = LossyStdout { tx };
        for i in 0..EMITTED {
            let mut w = make.make_writer();
            w.write_all(format!("line-{i}\n").as_bytes()).unwrap();
        }
        assert_eq!(
            counters::get(&counters::LOG_LINES_DROPPED) - before,
            (EMITTED - BOUND) as u64,
            "everything past the bound is dropped and counted",
        );

        let mut survived = Vec::new();
        while let Ok(Msg::Line(line)) = rx.try_recv() {
            survived.push(String::from_utf8(line).expect("test lines are text"));
        }
        let expected: Vec<String> = (0..BOUND).map(|i| format!("line-{i}\n")).collect();
        assert_eq!(
            survived, expected,
            "the queue holds the FIRST {BOUND} lines in emission order: the NEWEST line is the \
             one dropped, and a queued line is never displaced",
        );

        // An event that wrote no bytes ships no line and drops nothing.
        let (tx2, rx2) = sync_channel::<Msg>(1);
        let empty = LossyStdout { tx: tx2 };
        let after_fill = counters::get(&counters::LOG_LINES_DROPPED);
        drop(empty.make_writer());
        assert!(rx2.try_recv().is_err(), "no bytes written = no line shipped");
        assert_eq!(counters::get(&counters::LOG_LINES_DROPPED), after_fill);
    }
}
