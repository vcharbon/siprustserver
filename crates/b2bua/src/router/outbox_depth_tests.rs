//! The outbox's published depth counts each entry out once, however its
//! effects end: run through, panicked, or dropped with the task that ran
//! them; on each path that runs an entry.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;

use super::{Effects, Outboxes};
use crate::dispatch::InFlight;
use crate::metrics::B2buaMetrics;
use crate::repl::{Changelog, SyncLevel, WritePath};
use crate::store::HoldTarget;
use crate::turn_probe::Released;

const PEER: &str = "w2";

/// How an entry's effects end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Runs,
    Panics,
    /// Never, until the task that runs them is aborted.
    Hangs,
}

fn effects(end: End) -> Effects {
    Box::new(move |_| {
        Box::pin(async move {
            tokio::task::yield_now().await;
            match end {
                End::Runs => {}
                End::Panics => panic!("probe: effects panic"),
                End::Hangs => std::future::pending().await,
            }
            true
        })
    })
}

/// Outboxes over a change log whose backup is live, their drainers in
/// `in_flight`.
struct Bench {
    log: Changelog,
    outboxes: Arc<Outboxes>,
    in_flight: InFlight,
    _serving: Box<dyn std::any::Any + Send>,
}

fn bench() -> Bench {
    use repl_net::frame::{Partition, Watermark};
    let log = Changelog::new(1, sip_clock::Clock::test_at(0));
    let serving = log.serving(PEER, Partition::Bak);
    log.note_applied(PEER, None, Partition::Bak, Watermark::new(1, 0));
    let path = WritePath {
        sync: SyncLevel::Applied,
        sync_cap: Duration::from_millis(100),
        ..WritePath::default()
    };
    let in_flight = InFlight::default();
    let wired = Some((path, log.clone()));
    let outboxes = Arc::new(Outboxes::new(wired, B2buaMetrics::new(), in_flight.clone()));
    Bench { log, outboxes, in_flight, _serving: Box::new(serving) }
}

impl Bench {
    /// Queue an entry of the call behind a write its backup has not applied.
    async fn queue(&self, end: End) {
        use repl_net::frame::Partition;
        let at = self.log.bump_put(PEER, "c", Partition::Bak);
        let wait = HoldTarget { peer: PEER.to_string(), partition: Partition::Bak, at };
        self.outboxes.push("c", Some(wait), effects(end)).await;
    }
}

/// Run `work` as a turn's task, aborted once it hangs; a panic stays its own.
/// What the outbox still holds then leaves.
async fn as_a_turn(work: impl std::future::Future<Output = ()> + Send + 'static) {
    let turn = tokio::spawn(AssertUnwindSafe(work).catch_unwind());
    tokio::time::sleep(Duration::from_secs(1)).await;
    turn.abort();
    let _ = turn.await;
    tokio::time::sleep(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn an_entry_run_at_once_is_counted_out() {
    for end in [End::Runs, End::Panics, End::Hangs] {
        let b = bench();
        let outboxes = b.outboxes.clone();
        let push = async move {
            outboxes.push("c", None, effects(end)).await;
        };
        as_a_turn(push).await;
        assert_eq!(b.outboxes.depth(), 0, "{end:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_entry_its_drainer_sends_is_counted_out() {
    for end in [End::Runs, End::Panics, End::Hangs] {
        let b = bench();
        b.queue(end).await;
        b.queue(End::Runs).await;
        assert_eq!(b.outboxes.depth(), 2, "{end:?}: both wait");
        tokio::time::sleep(Duration::from_secs(1)).await;
        b.in_flight.halt();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(b.outboxes.depth(), 0, "{end:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_entry_a_release_sends_is_counted_out() {
    for end in [End::Runs, End::Panics, End::Hangs] {
        let b = bench();
        b.queue(end).await;
        b.queue(End::Runs).await;
        let outboxes = b.outboxes.clone();
        as_a_turn(async move { outboxes.release("c", Released::CallReleased).await }).await;
        assert_eq!(b.outboxes.depth(), 0, "{end:?}");
    }
}
