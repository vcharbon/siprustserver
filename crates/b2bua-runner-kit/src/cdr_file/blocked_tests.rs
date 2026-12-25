//! The file sink blocked behind the worker's CDR buffer: its file is a FIFO
//! whose reader stops reading, so the sink's write blocks the thread it runs
//! on once the pipe is full. Real threads and a real clock.

use std::io::{BufRead, BufReader};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use b2bua::cdr::{CdrDrop, CdrWriter, JsonRecordEncoder};
use b2bua::metrics::B2buaMetrics;

use super::tests::{a_call, scratch};
use super::FileCdrWriter;

/// The records the calls end with: far more than the pipe and the buffer
/// hold together.
const CALLS: u64 = 800;
/// The buffer's depth: its records alone overfill the pipe (64 KiB), so the
/// write blocks even when the CDR thread first runs once every call has ended.
const DEPTH: usize = 256;
/// The most the calls' terminations may take together, a blocked sink or
/// not: no write waits on the file, whose writes never return while it is
/// unread, so a loaded box's delay is all this bound absorbs.
const ALL_WRITES_WITHIN: Duration = Duration::from_secs(1);
/// The age that shows a record held by the blocked file: a record written
/// through clears it.
const STALLED: Duration = Duration::from_millis(50);
/// How long the test waits for the drainer to meet the full pipe, and for the
/// reader's lines once it reads again: far past any delay a loaded box adds,
/// never waited out by a passing run.
const SETTLE_WITHIN: Duration = Duration::from_secs(10);

/// The CDR thread's drainer holds the blocked file write, never the runtime
/// the calls end on: every call's termination returns at once, the records
/// past the full pipe and the full buffer are counted dropped, and once the
/// file is read again every record the buffer took reaches it, one line each.
#[tokio::test]
async fn a_blocked_file_sink_holds_no_call_and_writes_what_it_took_once_read_again() {
    crate::threads::start().expect("the runtime threads start");
    let fifo = scratch("blocked").join("cdr.fifo");
    let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo runs");
    assert!(made.success(), "the FIFO is made");
    let (read_on, read) = mpsc::channel::<()>();
    let (lines_tx, lines) = mpsc::channel::<String>();
    let reading = fifo.clone();
    std::thread::spawn(move || {
        let file = std::fs::File::open(&reading).expect("the reader opens the FIFO");
        let _ = read.recv();
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            let _ = lines_tx.send(line);
        }
    });
    let metrics = B2buaMetrics::new();
    let sink = FileCdrWriter::open(&fifo, std::sync::Arc::new(JsonRecordEncoder), metrics.clone())
        .expect("the sink opens the FIFO");
    let buffer = crate::buffered_cdr_writer(std::sync::Arc::new(sink), DEPTH, metrics.clone());

    let started = Instant::now();
    for n in 0..CALLS {
        buffer.write(&a_call(n), 2_000).await;
        tokio::task::yield_now().await;
    }
    let took = started.elapsed();
    assert!(took < ALL_WRITES_WITHIN, "the calls' terminations took {took:?}");
    let stalled_by = Instant::now() + SETTLE_WITHIN;
    while metrics.cdr_oldest_queued_age() < STALLED && Instant::now() < stalled_by {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let full = metrics.cdr_dropped_of(CdrDrop::BufferFull);
    assert!(full > 0, "the records past the full pipe and buffer are counted dropped");
    assert!(metrics.cdr_oldest_queued_age() >= STALLED, "the stall shows as the age");

    let _ = read_on.send(());
    let give_up = Instant::now() + SETTLE_WITHIN;
    let mut read_back = 0;
    while read_back + full < CALLS && Instant::now() < give_up {
        if lines.recv_timeout(Duration::from_millis(50)).is_ok() {
            read_back += 1;
        }
    }
    assert_eq!(read_back + full, CALLS, "each record a line, or a counted drop");
    while metrics.cdr_written_total() < read_back && Instant::now() < give_up {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(metrics.cdr_written_total(), read_back, "each line counted written");
    assert_eq!(metrics.cdr_dropped_total(), full, "no other drop");
}
