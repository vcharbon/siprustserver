//! The run's message log (`--message-records`): one JSON line per datagram a
//! call's endpoints sent or had delivered, read off the call's wire tap as
//! it crosses, duplicates included and the retransmit engine's re-sends left
//! out (the wire tap's own reach). A line states when, which side of the
//! call and which way, the method or the status, the CSeq, the
//! Content-Type, the body's length and digest, and the `o=` line of the
//! session description the message carries, bare or as a multipart part:
//! what one leg's sending and the other leg's taking can be joined on. The
//! whole form (`--message-records-whole`, [`super::whole`]) holds each
//! datagram's bytes instead, off the call's copy tap.
//!
//! One thread off the call path writes the file, through a queue of 65 536
//! lines, so a disk stall delays no call: a line that finds the queue full,
//! or the log closed, and the lines of a write the file refuses are dropped
//! and counted ([`MessageLog::dropped`]). A queued line reaches the file
//! within a second.

use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sip_clock::Clock;
use sip_message::sniff::{body, header_value, session_description};

use super::whole::CallCopies;
use crate::mux::{CopyTap, Datagram, Dir, Lane, WireTap};

/// The lines waiting for the log's writer.
const QUEUE_MAX: usize = 65_536;

/// The bytes of whole lines the writer gathers before one write.
const LINES_MAX: usize = 64 * 1024;

/// The longest a line of an opened log waits for the file.
const FLUSH_EVERY: Duration = Duration::from_millis(1000);

/// The message log: its queue and its writer, open until
/// [`MessageLog::close`].
pub struct MessageLog {
    lines: Mutex<Option<SyncSender<String>>>,
    writer: Mutex<Option<JoinHandle<()>>>,
    dropped: Arc<AtomicU64>,
    whole: bool,
}

impl MessageLog {
    /// A log appending digest lines to `file`, created with its directory.
    pub fn open(file: &Path) -> std::io::Result<Self> {
        Self::open_flushing(file, FLUSH_EVERY)
    }

    /// A log appending to `file`, each line in the file at most
    /// `flush_every` after it was queued.
    fn open_flushing(file: &Path, flush_every: Duration) -> std::io::Result<Self> {
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let out = std::fs::OpenOptions::new().create(true).append(true).open(file)?;
        let (tx, rx) = sync_channel(QUEUE_MAX);
        let dropped = Arc::new(AtomicU64::new(0));
        let batch = Batch::new(out, file.to_path_buf(), flush_every, dropped.clone());
        let writer = std::thread::Builder::new()
            .name("message-log".into())
            .spawn(move || write_loop(rx, batch))?;
        let (lines, writer) = (Mutex::new(Some(tx)), Mutex::new(Some(writer)));
        Ok(Self { lines, writer, dropped, whole: false })
    }

    /// The log in its whole form ([`super::whole`]).
    pub fn whole(self) -> Self {
        Self { whole: true, ..self }
    }

    /// One call's copy tap, writing the whole form's lines stamped on
    /// `clock`; `None` for a digest log.
    pub fn copy_tap(self: &Arc<Self>, clock: Clock) -> Option<Arc<dyn CopyTap>> {
        self.whole.then(|| Arc::new(CallCopies::new(self.clone(), clock)) as Arc<dyn CopyTap>)
    }

    /// `inner`, the call's wire tap, preceded by the log's digest line for
    /// each datagram, stamped on `clock`; `inner` alone for a whole log.
    pub fn tap(self: &Arc<Self>, clock: Clock, inner: WireTap) -> WireTap {
        if self.whole {
            return inner;
        }
        let log = self.clone();
        Arc::new(move |lane, peer, dir, d| {
            log.write(&line(clock.now_ms(), lane, peer, dir, d));
            inner(lane, peer, dir, d);
        })
    }

    /// Queue `line` for the writer, or count it dropped.
    pub(super) fn write(&self, line: &Value) {
        let text = line.to_string();
        let queued =
            self.lines.lock().unwrap().as_ref().is_some_and(|tx| tx.try_send(text).is_ok());
        if !queued {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The lines lost so far: queued at a full queue or once closed, or in a
    /// write the file refused.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Write every queued line to the file and stop the writer; later lines
    /// are dropped and counted.
    pub fn close(&self) {
        drop(self.lines.lock().unwrap().take());
        if let Some(writer) = self.writer.lock().unwrap().take() {
            let _ = writer.join();
        }
    }
}

/// The lines the writer gathered and not yet handed to the file.
struct Batch {
    file: File,
    path: PathBuf,
    gathered: Vec<u8>,
    lines: u64,
    written_at: Instant,
    flush_every: Duration,
    dropped: Arc<AtomicU64>,
}

impl Batch {
    fn new(file: File, path: PathBuf, flush_every: Duration, dropped: Arc<AtomicU64>) -> Self {
        let written_at = Instant::now();
        Self { file, path, gathered: Vec::new(), lines: 0, written_at, flush_every, dropped }
    }

    /// Gather `line`; write the batch past [`LINES_MAX`] bytes or
    /// `flush_every` after the last write.
    fn push(&mut self, line: &str) {
        self.gathered.extend_from_slice(line.as_bytes());
        self.gathered.push(b'\n');
        self.lines += 1;
        if self.gathered.len() >= LINES_MAX || self.written_at.elapsed() >= self.flush_every {
            self.write();
        }
    }

    /// Hand the gathered lines to the file in one write; a write refused
    /// counts its lines dropped.
    fn write(&mut self) {
        self.written_at = Instant::now();
        if self.gathered.is_empty() {
            return;
        }
        if let Err(e) = self.file.write_all(&self.gathered) {
            self.dropped.fetch_add(self.lines, Ordering::Relaxed);
            eprintln!("[loadgen] message log {}: {e}", self.path.display());
        }
        self.gathered.clear();
        self.lines = 0;
    }
}

/// Append each queued line to the file within the batch's `flush_every`, and
/// every one when the log closes.
fn write_loop(rx: Receiver<String>, mut batch: Batch) {
    loop {
        match rx.recv_timeout(batch.flush_every) {
            Ok(line) => batch.push(&line),
            Err(RecvTimeoutError::Timeout) => batch.write(),
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    batch.write();
}

/// The `o=` line of the session description `raw` carries.
fn origin_line(raw: &[u8]) -> Option<String> {
    let sdp = String::from_utf8_lossy(session_description(raw)?).into_owned();
    sdp.lines().find(|l| l.starts_with("o=")).map(str::to_string)
}

/// The line of `d`, which the endpoint `lane` sent to (`Out`) or took from
/// (`In`) `peer` at `at_ms`.
pub fn line(at_ms: i64, lane: &Lane, peer: SocketAddr, dir: Dir, d: &Datagram<'_>) -> Value {
    let raw = d.raw();
    let id = d.id();
    let carried = body(raw).unwrap_or_default();
    json!({
        "t_ms": at_ms,
        "call_id": id.call_id,
        "side": lane.leg.as_deref().unwrap_or("caller"),
        "dir": if dir == Dir::Out { "out" } else { "in" },
        "peer": peer.to_string(),
        "method": id.method,
        "status": id.status,
        "cseq": id.cseq.map(|n| format!("{n} {}", id.cseq_method.unwrap_or_default())),
        "content_type": header_value(raw, "Content-Type"),
        "body_len": carried.len(),
        "body_digest": sip_message::body_digest(carried).map(|h| format!("{h:016x}")),
        "sdp_o": origin_line(raw),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const UPDATE: &[u8] = b"UPDATE sip:bob@192.0.2.2 SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1\r\n\
Call-ID: c1@192.0.2.1\r\n\
CSeq: 3 UPDATE\r\n\
Content-Type: multipart/mixed;boundary=bnd\r\n\
\r\n\
--bnd\r\n\
Content-Type: text/plain\r\n\
\r\n\
hello\r\n\
--bnd\r\n\
Content-Type: application/sdp\r\n\
\r\n\
v=0\r\n\
o=- 123456789012345 2 IN IP4 192.0.2.1\r\n\
s=-\r\n\
--bnd--\r\n";

    #[test]
    fn a_multipart_offer_s_line_states_its_sdp_part_s_origin() {
        let lane = Lane::new("192.0.2.1:5060".parse().unwrap(), None, None);
        let peer = "192.0.2.2:5070".parse().unwrap();
        let v = line(42, &lane, peer, Dir::Out, &Datagram::sniff(UPDATE));
        assert_eq!(v["side"], "caller");
        assert_eq!(v["dir"], "out");
        assert_eq!(v["method"], "UPDATE");
        assert_eq!(v["cseq"], "3 UPDATE");
        assert_eq!(v["content_type"], "multipart/mixed;boundary=bnd");
        assert_eq!(v["sdp_o"], "o=- 123456789012345 2 IN IP4 192.0.2.1");
        assert!(v["body_digest"].as_str().is_some_and(|d| d.len() == 16), "{v}");
    }

    #[test]
    fn a_bodyless_response_s_line_states_no_body() {
        let ok = b"SIP/2.0 200 OK\r\nCall-ID: c1@192.0.2.1\r\nCSeq: 3 UPDATE\r\n\
Content-Length: 0\r\n\r\n";
        let lane = Lane::new("192.0.2.2:5070".parse().unwrap(), None, Some("bob"));
        let v = line(7, &lane, "192.0.2.1:5060".parse().unwrap(), Dir::In, &Datagram::sniff(ok));
        assert_eq!((v["side"].as_str(), v["dir"].as_str()), (Some("bob"), Some("in")));
        assert_eq!(v["status"], 200);
        assert_eq!(v["body_len"], 0);
        assert!(v["body_digest"].is_null() && v["sdp_o"].is_null(), "{v}");
    }

    /// A directory of the test's own, removed with it, pass or fail.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("the scratch directory");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A log on a pipe its reader never drains, the way a stalled disk takes
    /// no write, and the reader's end, held until the sender is dropped.
    fn stalled_log(dir: &Scratch) -> (MessageLog, std::sync::mpsc::Sender<()>) {
        let fifo = dir.0.join("stalled.jsonl");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status().expect("mkfifo runs");
        assert!(made.success(), "the pipe is made");
        let (release, released) = std::sync::mpsc::channel::<()>();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let reader = std::fs::File::open(&path).expect("the pipe opens for reading");
            let _ = released.recv();
            drop(reader);
        });
        (MessageLog::open(&fifo).expect("the log opens"), release)
    }

    /// How long the log takes no further line before its caller counts as
    /// blocked, far over what a loaded box makes one line wait.
    const BLOCKED_AFTER: Duration = Duration::from_secs(20);

    /// A file that stops taking writes blocks no caller of the log: lines keep
    /// going in past a full queue, however slowly. A wait under
    /// [`BLOCKED_AFTER`] on a line is not seen.
    #[test]
    fn a_stalled_file_blocks_no_line() {
        let dir = Scratch::new("loadgen-msglog-stall");
        let (log, release) = stalled_log(&dir);
        let log = Arc::new(log);
        let lane = Lane::new("192.0.2.1:5060".parse().unwrap(), None, None);
        let peer = "192.0.2.2:5070".parse().unwrap();
        let v = line(1, &lane, peer, Dir::Out, &Datagram::sniff(UPDATE));
        let taken = Arc::new(AtomicU64::new(0));
        let (done, finished) = std::sync::mpsc::channel();
        let writer = {
            let (log, taken) = (log.clone(), taken.clone());
            std::thread::spawn(move || {
                for _ in 0..QUEUE_MAX + 2000 {
                    log.write(&v);
                    taken.fetch_add(1, Ordering::Relaxed);
                }
                let _ = done.send(());
            })
        };
        let mut seen = 0;
        let returned = loop {
            let ended = finished.recv_timeout(BLOCKED_AFTER);
            let now = taken.load(Ordering::Relaxed);
            if ended.is_ok() || now == seen {
                break ended;
            }
            seen = now;
        };
        drop(release);
        writer.join().expect("the writer ends");
        assert!(returned.is_ok(), "line {seen} waits on a stalled file");
        log.close();
    }

    /// The lines past the queue on a stalled file, those of the writes the
    /// file refuses, and a line written once the log is closed are counted.
    #[test]
    fn the_lines_the_log_cannot_take_are_counted_dropped() {
        let dir = Scratch::new("loadgen-msglog-dropped");
        let (log, release) = stalled_log(&dir);
        let lane = Lane::new("192.0.2.1:5060".parse().unwrap(), None, None);
        let v =
            line(1, &lane, "192.0.2.2:5070".parse().unwrap(), Dir::Out, &Datagram::sniff(UPDATE));
        let past = 5000;
        for _ in 0..QUEUE_MAX + past {
            log.write(&v);
        }
        let stalled = log.dropped();
        assert!(
            stalled >= past as u64 - 1000,
            "past the queue, less what the writer took: {stalled}"
        );
        drop(release);
        log.close();
        let closed = log.dropped();
        assert!(closed >= (QUEUE_MAX + past - 1000) as u64, "the writes refused: {closed}");
        log.write(&v);
        assert_eq!(log.dropped(), closed + 1, "a line after close");
    }

    /// A whole log's copies past the queue are counted as a digest's are.
    #[test]
    fn the_copies_a_whole_log_cannot_take_are_counted_dropped() {
        let dir = Scratch::new("loadgen-msglog-whole-dropped");
        let (log, release) = stalled_log(&dir);
        let log = Arc::new(log.whole());
        let tap = log.copy_tap(Clock::test_at(0)).expect("a whole log has a copy tap");
        let lane = Lane::new("192.0.2.1:5060".parse().unwrap(), None, None);
        let (peer, d) = ("192.0.2.2:5070".parse().unwrap(), Datagram::sniff(UPDATE));
        let past = 5000;
        for _ in 0..QUEUE_MAX + past {
            tap.arrived(&lane, &d, peer);
        }
        let stalled = log.dropped();
        drop(release);
        log.close();
        assert!(
            stalled >= past as u64 - 1000,
            "past the queue, less what the writer took: {stalled}"
        );
    }

    #[test]
    fn the_log_writes_one_line_per_datagram_until_closed() {
        let dir = Scratch::new("loadgen-msglog");
        let file = dir.0.join("messages.jsonl");
        let log = MessageLog::open(&file).expect("the log opens");
        let lane = Lane::new("192.0.2.1:5060".parse().unwrap(), None, None);
        let peer = "192.0.2.2:5070".parse().unwrap();
        log.write(&line(1, &lane, peer, Dir::Out, &Datagram::sniff(UPDATE)));
        log.close();
        log.write(&line(2, &lane, peer, Dir::Out, &Datagram::sniff(UPDATE)));
        let text = std::fs::read_to_string(&file).expect("the log reads");
        let lines: Vec<Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines.len(), 1, "{text}");
        assert_eq!(lines[0]["t_ms"], 1);
    }

    /// The flush period of the logs below, far under [`FIRST_LINE_WITHIN`].
    const FLUSH_TEST: Duration = Duration::from_millis(300);

    /// How long a test waits for the first line, far over [`FLUSH_TEST`].
    const FIRST_LINE_WITHIN: Duration = Duration::from_secs(10);

    /// The log's first line as the file shows it while the log stays open,
    /// with a line queued every `trickle` until it shows (one line alone
    /// when `None`); `None` when none shows within [`FIRST_LINE_WITHIN`].
    fn first_line_while_open(name: &str, trickle: Option<Duration>) -> Option<Value> {
        let dir = Scratch::new(name);
        let file = dir.0.join("messages.jsonl");
        let log = MessageLog::open_flushing(&file, FLUSH_TEST).expect("the log opens");
        let started = Instant::now();
        let mut queued = 0;
        log.write(&json!(queued));
        let shown = loop {
            let text = std::fs::read_to_string(&file).expect("the log reads");
            if let Some(first) = text.lines().next().filter(|_| text.ends_with('\n')) {
                break Some(serde_json::from_str(first).expect("a JSON line"));
            }
            if started.elapsed() >= FIRST_LINE_WITHIN {
                break None;
            }
            std::thread::sleep(trickle.unwrap_or(Duration::from_millis(20)));
            if trickle.is_some() {
                queued += 1;
                log.write(&json!(queued));
            }
        };
        log.close();
        shown
    }

    /// A line no other follows reaches the file within the flush period,
    /// the log still open.
    #[test]
    fn a_lone_line_reaches_the_file_while_the_log_stays_open() {
        let shown = first_line_while_open("loadgen-msglog-lone", None);
        assert_eq!(shown, Some(json!(0)), "the line in the file before close");
    }

    /// Lines queued closer together than the flush period still reach the
    /// file within it, the log still open.
    #[test]
    fn lines_closer_than_the_flush_period_reach_the_file_while_the_log_stays_open() {
        let shown =
            first_line_while_open("loadgen-msglog-trickle", Some(Duration::from_millis(20)));
        assert_eq!(shown, Some(json!(0)), "the first line in the file before close");
    }
}
