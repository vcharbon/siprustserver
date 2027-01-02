//! The media record of each release the queue settles: one per release, its
//! end read from the relay's answer, or given up; a release an exit gave up
//! in flight is recorded at the give-up, and its late answer records
//! nothing more. Each scenario ends on the invariant: the releases counted
//! equal the records counted, written or dropped by every reason.

use std::sync::Mutex as StdMutex;

use sip_clock::Clock;

use super::*;
use crate::anchor::record::{MediaRecord, MediaRecordSink, RecordRefused};
use crate::anchor::{SideRecord, SideReport, Tally};

/// The records a sink wrote, in order.
#[derive(Default)]
struct Kept(StdMutex<Vec<MediaRecord>>);

#[async_trait]
impl MediaRecordSink for Kept {
    async fn write(&self, record: &MediaRecord) -> Result<(), RecordRefused> {
        self.0.lock().unwrap().push(record.clone());
        Ok(())
    }
}

impl Kept {
    /// Each record's session and end, in order.
    fn ends(&self) -> Vec<(String, SessionEnd)> {
        self.0.lock().unwrap().iter().map(|r| (r.incarnation.clone(), r.end)).collect()
    }
}

/// A relay that answers each release by the answer the test gives its name.
struct Answering(Vec<(&'static str, Answer)>);

#[async_trait]
impl AnchorPort for Answering {
    fn pair(&self) -> &str {
        "pair-a"
    }

    async fn open(&self, _: &Open) -> Result<AnchorGrant, AnchorRefused> {
        Err(AnchorRefused("no opening in these tests".to_string()))
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        let answer = self.0.iter().find(|(name, _)| *name == command.session());
        answer.map(|(_, a)| a.clone()).ok_or_else(|| Unreachable("scripted".to_string()))
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(BTreeSet::new())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        Ok(Probe::default())
    }
}

/// A sink whose every write waits for ever.
struct Stuck;

#[async_trait]
impl MediaRecordSink for Stuck {
    async fn write(&self, _: &MediaRecord) -> Result<(), RecordRefused> {
        std::future::pending().await
    }
}

/// A started queue on `port`, its records written to the sink it returns.
fn recording(port: Arc<dyn AnchorPort>) -> (Arc<CommandQueue>, Arc<Kept>) {
    recording_under(port, RelayBounds::default())
}

/// [`recording`] under `bounds`.
fn recording_under(
    port: Arc<dyn AnchorPort>,
    bounds: RelayBounds,
) -> (Arc<CommandQueue>, Arc<Kept>) {
    let sink = Arc::new(Kept::default());
    (recording_to(port, bounds, sink.clone()), sink)
}

/// A started queue on `port` under `bounds`, its records written to `sink`.
fn recording_to(
    port: Arc<dyn AnchorPort>,
    bounds: RelayBounds,
    sink: Arc<dyn MediaRecordSink>,
) -> Arc<CommandQueue> {
    let bound = crate::anchor::DEFAULT_RECORD_BOUND;
    let (recorder, writer) = Recorder::start(sink, bound, "pair-a", Clock::test_at(0));
    tokio::spawn(writer);
    let queue = CommandQueue::recording(port, &bounds, Box::new(|_| {}), Some(recorder));
    start(&queue);
    queue
}

/// Every release `queue` counted handed one record, counted written or
/// dropped by its reason.
fn every_release_recorded(queue: &CommandQueue) {
    let counts = queue.counts();
    assert_eq!(counts.records(), counts.releases(), "one record a release: {counts:#?}");
}

fn carried() -> SessionReport {
    let side = |packets| SideReport {
        received: Tally { packets, bytes: packets * 172 },
        sent: Tally { packets: packets + 2, bytes: (packets + 2) * 172 },
        ..SideReport::default()
    };
    SessionReport { caller: Some(side(10)), callee: Some(side(12)) }
}

/// Each release's record says how the relay answered it, a report holding
/// no side read as a release unreported, and each answer is counted by it.
#[tokio::test(start_paused = true)]
async fn each_release_is_recorded_and_counted_by_the_relay_s_answer() {
    let port = Answering(vec![
        ("w0|a@h|t#k1", Answer::Released(carried())),
        ("w0|b@h|t#k2", Answer::Released(SessionReport::default())),
        ("w0|c@h|t#k3", Answer::NotHeld),
        ("w0|d@h|t#k4", Answer::Refused("busy".to_string())),
    ]);
    let (queue, sink) = recording(Arc::new(port));
    for name in ["w0|a@h|t#k1", "w0|b@h|t#k2", "w0|c@h|t#k3", "w0|d@h|t#k4"] {
        queue.push(release(name));
    }
    settle().await;
    settle().await;
    let ends = [
        ("w0|a@h|t#k1".to_string(), SessionEnd::Released),
        ("w0|b@h|t#k2".to_string(), SessionEnd::Unreported),
        ("w0|c@h|t#k3".to_string(), SessionEnd::NotHeld),
        ("w0|d@h|t#k4".to_string(), SessionEnd::Refused),
    ];
    assert_eq!(sink.ends(), ends);
    let reported = sink.0.lock().unwrap()[0].clone();
    let report = |side: Option<SideRecord>| side.map(|side| side.report);
    let (caller, callee) = (report(reported.caller), report(reported.callee));
    assert_eq!(SessionReport { caller, callee }, carried());
    let counts = queue.counts();
    let by_answer = (
        counts.releases_reported,
        counts.releases_unreported,
        counts.releases_not_held,
        counts.releases_refused,
    );
    assert_eq!(by_answer, (1, 1, 1, 1));
    assert_eq!(counts.records_written, 4);
    every_release_recorded(&queue);
}

/// An exit's flush gives up a release whose send the relay holds: its
/// record, given up, is written within the flush; the relay's answer after
/// it records nothing more, and counts no answer.
#[tokio::test(start_paused = true)]
async fn a_release_given_up_in_flight_at_an_exit_is_recorded_once() {
    let port = Arc::new(Scripted::gated());
    let (queue, sink) = recording(port.clone());
    queue.push(release("w0|a@h|t#k1"));
    settle().await;
    let flush = queue.flush(Duration::from_millis(500)).await;
    assert_eq!(flush.given_up, 1);
    settle().await;
    assert_eq!(sink.ends(), [("w0|a@h|t#k1".to_string(), SessionEnd::GivenUp)]);

    port.let_go(1);
    settle().await;
    settle().await;
    assert_eq!(sink.ends().len(), 1, "the late answer writes no second record");
    let counts = queue.counts();
    assert_eq!((counts.releases_given_up, counts.releases_unreported), (1, 0));
    every_release_recorded(&queue);
}

/// An opening awaited for its late answer at an exit is given up there and
/// counted a release given up: it leaves its record, given up, written
/// within the flush.
#[tokio::test(start_paused = true)]
async fn a_late_opening_given_up_at_an_exit_leaves_its_record_given_up() {
    let (queue, sink) = recording(Arc::new(Scripted::default()));
    let late = queue.late_open("w0|a@h|t#k1");
    let flush = queue.flush(Duration::from_millis(100)).await;
    settle().await;
    assert_eq!((flush.given_up, queue.counts().releases_given_up), (1, 1));
    assert_eq!(sink.ends(), [("w0|a@h|t#k1".to_string(), SessionEnd::GivenUp)]);
    drop(late);
    every_release_recorded(&queue);
}

/// The dispatcher panics with a release in flight past its retry bound:
/// the recovery gives it up, and its record, given up, is written once.
#[tokio::test(start_paused = true)]
async fn a_release_a_dispatcher_panic_gives_up_leaves_one_record_given_up() {
    let port = Arc::new(Scripted::gated());
    let retry = Duration::from_secs(2);
    let bounds = RelayBounds { retry, send: retry * 5, ..RelayBounds::default() };
    let (queue, sink) = recording_under(port.clone(), bounds);
    queue.push(release("w0|a@h|t#k1"));
    settle().await;
    advance_settled(retry + Duration::from_millis(500)).await;
    queue.dispatch_panics.store(true, Ordering::SeqCst);
    queue.wake.notify_one();
    settle().await;
    settle().await;
    assert_eq!(given_up(&queue), (1, 0), "given up at the panic");
    assert_eq!(sink.ends(), [("w0|a@h|t#k1".to_string(), SessionEnd::GivenUp)]);
    port.let_go(1);
    settle().await;
    assert_eq!(sink.ends().len(), 1, "the late answer writes no second record");
    every_release_recorded(&queue);
}

/// A sink that never writes holds one record in its hands and one in the
/// buffer when the exit's bound comes: both are counted dropped at the
/// exit, and so is a record handed after it, whatever the writer does
/// later.
#[tokio::test(start_paused = true)]
async fn the_records_unwritten_at_the_exit_s_bound_are_counted_dropped_at_the_exit() {
    let queue =
        recording_to(Arc::new(Scripted::default()), RelayBounds::default(), Arc::new(Stuck));
    queue.push(release("w0|a@h|t#k1"));
    queue.push(release("w0|b@h|t#k2"));
    settle().await;
    settle().await;
    let counts = queue.counts();
    assert_eq!((counts.releases_unreported, counts.records()), (2, 0), "none written yet");
    queue.settle_records(Instant::now() + Duration::from_millis(100)).await;
    assert_eq!(queue.counts().records_dropped_exit, 2);
    every_release_recorded(&queue);
    queue.push(release("w0|c@h|t#k3"));
    settle().await;
    settle().await;
    assert_eq!(queue.counts().records_dropped_exit, 3, "handed after the exit's bound");
    every_release_recorded(&queue);
}
