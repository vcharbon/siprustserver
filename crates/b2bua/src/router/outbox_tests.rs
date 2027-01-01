//! The outbox's order and release rules (ADR-0055 §3), on a paused clock and
//! a change log whose backup reports are driven by hand.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use repl_net::frame::{Partition, Watermark};
use sip_clock::Clock;

use super::{Effects, Outboxes};
use crate::metrics::B2buaMetrics;
use crate::repl::{Changelog, SyncLevel, WritePath};
use crate::store::{CallState, HoldTarget, TurnGuard};
use crate::turn_probe::Released;

const CAP: Duration = Duration::from_millis(100);

/// The lock of `call_ref`, for a turn that waits for its outbox.
async fn turn_of(call_ref: &str) -> TurnGuard {
    CallState::new("w0", B2buaMetrics::new()).lock(call_ref).await
}

const PEER: &str = "w2";

/// What the entries sent, in the order they left.
type Sent = Arc<Mutex<Vec<(&'static str, Released)>>>;

struct Bench {
    log: Changelog,
    outboxes: Arc<Outboxes>,
    metrics: B2buaMetrics,
    sent: Sent,
    /// The backup's flow, connected while it is held.
    serving: Box<dyn std::any::Any>,
}

/// Outboxes at `sync` over a change log whose backup `PEER` is live and
/// bootstrapped.
fn at(sync: SyncLevel) -> Bench {
    let log = Changelog::new(1, Clock::test_at(0));
    let serving = log.serving(PEER, Partition::Bak);
    log.note_applied(PEER, None, Partition::Bak, Watermark::new(1, 0));
    let metrics = B2buaMetrics::new();
    let path = WritePath { sync, sync_cap: CAP, ..WritePath::default() };
    let outboxes =
        Arc::new(Outboxes::new(Some((path, log.clone())), metrics.clone(), Default::default()));
    Bench { log, outboxes, metrics, sent: Sent::default(), serving: Box::new(serving) }
}

impl Bench {
    /// Log a write of `call_ref` and name what an entry queued now waits for.
    fn write(&self, call_ref: &str) -> HoldTarget {
        let at = self.log.bump_put(PEER, call_ref, Partition::Bak);
        HoldTarget { peer: PEER.to_string(), partition: Partition::Bak, at }
    }

    fn apply(&self, counter: u64) {
        self.log.note_applied(PEER, None, Partition::Bak, Watermark::new(1, counter));
    }

    fn effects(&self, name: &'static str) -> Effects {
        let sent = self.sent.clone();
        Box::new(move |released| {
            Box::pin(async move {
                sent.lock().unwrap().push((name, released));
                true
            })
        })
    }

    /// Effects that take `busy` to run before they record `name`.
    fn slow_effects(&self, name: &'static str, busy: Duration) -> Effects {
        let sent = self.sent.clone();
        Box::new(move |released| {
            Box::pin(async move {
                tokio::time::sleep(busy).await;
                sent.lock().unwrap().push((name, released));
                true
            })
        })
    }

    async fn push(&self, call_ref: &str, wait: Option<HoldTarget>, name: &'static str) {
        self.outboxes.push(call_ref, wait, self.effects(name)).await;
    }

    fn sent(&self) -> Vec<(&'static str, Released)> {
        self.sent.lock().unwrap().clone()
    }
}

async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_entry_leaves_once_its_backup_applied_the_write() {
    let b = at(SyncLevel::Applied);
    let wait = b.write("c1");
    b.push("c1", Some(wait), "200").await;
    settle().await;
    assert!(b.sent().is_empty(), "not applied yet");
    assert_eq!(b.outboxes.depth(), 1);
    b.apply(1);
    settle().await;
    assert_eq!(b.sent(), vec![("200", Released::Applied)]);
    assert_eq!(b.outboxes.depth(), 0);
    assert_eq!(b.metrics.outbox_released_total(Released::Capped), 0);
}

#[tokio::test(start_paused = true)]
async fn a_later_entry_never_overtakes_an_earlier_one() {
    let b = at(SyncLevel::Applied);
    let wait = b.write("c1");
    b.push("c1", Some(wait), "ack").await;
    b.push("c1", None, "bye").await;
    settle().await;
    assert!(b.sent().is_empty(), "the BYE waits behind the ACK");
    b.apply(1);
    settle().await;
    assert_eq!(b.sent(), vec![("ack", Released::Applied), ("bye", Released::AtOnce)]);
}

#[tokio::test(start_paused = true)]
async fn each_entry_leaves_at_its_own_cap_counted_and_flagged() {
    let b = at(SyncLevel::Applied);
    let first = b.write("c1");
    b.push("c1", Some(first), "first").await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    let second = b.write("c1");
    b.push("c1", Some(second), "second").await;
    tokio::time::sleep(CAP - Duration::from_millis(60) - Duration::from_millis(1)).await;
    settle().await;
    assert!(b.sent().is_empty(), "before the first cap");
    tokio::time::sleep(Duration::from_millis(1)).await;
    settle().await;
    assert_eq!(b.sent(), vec![("first", Released::Capped)], "the first at its own cap");
    tokio::time::sleep(Duration::from_millis(59)).await;
    settle().await;
    assert_eq!(b.sent().len(), 1, "the second's cap counts from its own enqueue");
    tokio::time::sleep(Duration::from_millis(1)).await;
    settle().await;
    assert_eq!(b.sent()[1], ("second", Released::Capped));
    assert_eq!(b.metrics.outbox_released_total(Released::Capped), 2, "each cap hit counted");
}

#[tokio::test(start_paused = true)]
async fn a_later_write_never_extends_an_earlier_entrys_wait_past_its_cap() {
    let b = at(SyncLevel::Applied);
    let first = b.write("c1");
    b.push("c1", Some(first), "first").await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    // The call's entry moves to the later write, which records the first too.
    b.write("c1");
    b.apply(1);
    settle().await;
    assert!(b.sent().is_empty(), "the write it waits for moved on");
    tokio::time::sleep(Duration::from_millis(40)).await;
    settle().await;
    assert_eq!(b.sent(), vec![("first", Released::Capped)], "released at its own cap");
}

#[tokio::test(start_paused = true)]
async fn another_calls_applied_write_never_releases_an_entry() {
    let b = at(SyncLevel::Applied);
    let a1 = b.write("a");
    b.push("a", Some(a1), "a").await;
    b.write("b");
    b.write("a");
    b.apply(2);
    settle().await;
    assert!(b.sent().is_empty(), "B's applied write does not stand for A's");
    b.apply(3);
    settle().await;
    assert_eq!(b.sent(), vec![("a", Released::Applied)]);
}

#[tokio::test(start_paused = true)]
async fn off_releases_at_once() {
    let b = at(SyncLevel::Off);
    let wait = b.write("c1");
    b.push("c1", Some(wait), "200").await;
    assert_eq!(b.sent(), vec![("200", Released::AtOnce)], "sent before the push returned");
    assert_eq!(b.outboxes.depth(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_call_with_no_backup_waits_for_nothing() {
    let b = at(SyncLevel::Applied);
    b.push("c1", None, "200").await;
    assert_eq!(b.sent(), vec![("200", Released::AtOnce)], "sent before the push returned");
}

#[tokio::test(start_paused = true)]
async fn an_entry_applied_already_leaves_at_once() {
    let b = at(SyncLevel::Applied);
    let wait = b.write("c1");
    b.apply(1);
    b.push("c1", Some(wait), "200").await;
    assert_eq!(b.sent(), vec![("200", Released::Applied)], "sent before the push returned");
}

#[tokio::test(start_paused = true)]
async fn a_released_call_sends_its_outbox_at_once() {
    let b = at(SyncLevel::Applied);
    let wait = b.write("c1");
    b.push("c1", Some(wait.clone()), "ack").await;
    b.push("c1", Some(wait), "bye").await;
    b.outboxes.release("c1", Released::CallReleased).await;
    assert_eq!(b.sent(), vec![("ack", Released::CallReleased), ("bye", Released::CallReleased)]);
    let guard = turn_of("c1").await;
    tokio::time::timeout(Duration::from_millis(1), b.outboxes.drained(&guard))
        .await
        .expect("the outbox is gone once released");
    assert_eq!(b.outboxes.depth(), 0);
    tokio::time::sleep(CAP).await;
    assert_eq!(b.sent().len(), 2, "nothing sent twice");
    assert_eq!(b.metrics.outbox_released_total(Released::Capped), 0, "a release is no cap hit");
}

#[tokio::test(start_paused = true)]
async fn a_backup_whose_flow_goes_down_releases_its_entries_unflagged_as_capped() {
    let Bench { log, outboxes, metrics, sent, serving } = at(SyncLevel::Applied);
    let at = log.bump_put(PEER, "c1", Partition::Bak);
    let wait = HoldTarget { peer: PEER.to_string(), partition: Partition::Bak, at };
    let effects: Effects = {
        let sent = sent.clone();
        Box::new(move |released| {
            Box::pin(async move {
                sent.lock().unwrap().push(("200", released));
                true
            })
        })
    };
    outboxes.push("c1", Some(wait), effects).await;
    settle().await;
    assert!(sent.lock().unwrap().is_empty());
    drop(serving);
    settle().await;
    assert_eq!(*sent.lock().unwrap(), vec![("200", Released::BackupLost)]);
    assert_eq!(metrics.outbox_released_total(Released::Capped), 0, "a lost backup is no cap hit");
}

#[tokio::test(start_paused = true)]
async fn drained_resolves_once_the_last_entry_left() {
    let b = at(SyncLevel::Applied);
    let wait = b.write("c1");
    b.push("c1", Some(wait), "final").await;
    let outboxes = b.outboxes.clone();
    let guard = turn_of("c1").await;
    let drained = tokio::spawn(async move { outboxes.drained(&guard).await });
    settle().await;
    assert!(!drained.is_finished(), "the entry is still queued");
    b.apply(1);
    tokio::time::timeout(Duration::from_millis(1), drained).await.expect("drained").unwrap();
    assert_eq!(b.sent(), vec![("final", Released::Applied)]);
}

/// The release counter's value per reason, in [`Released::ALL`] order.
fn released(metrics: &B2buaMetrics) -> Vec<(Released, u64)> {
    Released::ALL.iter().map(|r| (*r, metrics.outbox_released_total(*r))).collect()
}

/// `n` releases for `reason`, none for any other.
fn only(reason: Released, n: u64) -> Vec<(Released, u64)> {
    Released::ALL.iter().map(|r| (*r, if *r == reason { n } else { 0 })).collect()
}

#[tokio::test(start_paused = true)]
async fn an_applied_release_is_counted_applied() {
    let b = at(SyncLevel::Applied);
    let queued = b.write("c1");
    b.push("c1", Some(queued), "queued").await;
    b.apply(1);
    settle().await;
    let applied = b.write("c2");
    b.apply(2);
    b.push("c2", Some(applied), "at once").await;
    assert_eq!(b.sent().len(), 2);
    assert_eq!(released(&b.metrics), only(Released::Applied, 2), "queued and at once alike");
}

#[tokio::test(start_paused = true)]
async fn a_capped_release_is_counted_capped() {
    let b = at(SyncLevel::Applied);
    let wait = b.write("c1");
    b.push("c1", Some(wait), "200").await;
    tokio::time::sleep(CAP).await;
    settle().await;
    assert_eq!(b.sent(), vec![("200", Released::Capped)]);
    assert_eq!(released(&b.metrics), only(Released::Capped, 1));
}

#[tokio::test(start_paused = true)]
async fn a_release_on_a_lost_backup_is_counted_backup_lost() {
    let Bench { log, outboxes, metrics, sent, serving } = at(SyncLevel::Applied);
    let at = log.bump_put(PEER, "c1", Partition::Bak);
    let wait = HoldTarget { peer: PEER.to_string(), partition: Partition::Bak, at };
    let effects: Effects = {
        let sent = sent.clone();
        Box::new(move |released| {
            Box::pin(async move {
                sent.lock().unwrap().push(("200", released));
                true
            })
        })
    };
    outboxes.push("c1", Some(wait), effects).await;
    drop(serving);
    settle().await;
    assert_eq!(*sent.lock().unwrap(), vec![("200", Released::BackupLost)]);
    assert_eq!(released(&metrics), only(Released::BackupLost, 1));
}

#[tokio::test(start_paused = true)]
async fn a_release_with_no_live_backup_is_counted_no_live_backup() {
    let b = at(SyncLevel::Applied);
    b.push("c1", None, "alone").await;
    let wait = b.write("c2");
    b.push("c2", Some(wait), "ack").await;
    b.push("c2", None, "behind").await;
    b.apply(1);
    settle().await;
    assert_eq!(b.sent().len(), 3);
    let counted = released(&b.metrics);
    assert_eq!(counted[0], (Released::AtOnce, 2), "alone and queued behind alike");
    assert_eq!(Released::AtOnce.label(), "no_live_backup");
}

#[tokio::test(start_paused = true)]
async fn a_released_calls_entries_are_counted_call_released() {
    let b = at(SyncLevel::Applied);
    let wait = b.write("c1");
    b.push("c1", Some(wait.clone()), "ack").await;
    b.push("c1", Some(wait), "bye").await;
    b.outboxes.release("c1", Released::CallReleased).await;
    assert_eq!(released(&b.metrics), only(Released::CallReleased, 2));
}

/// The waits observed for `PEER`: `(count, sum in seconds)`.
fn round_trips(metrics: &B2buaMetrics) -> (u64, f64) {
    metrics.repl_round_trips(PEER).map_or((0, 0.0), |h| (h.count, h.sum))
}

#[tokio::test(start_paused = true)]
async fn a_held_entry_observes_its_wait_for_the_backups_report() {
    let b = at(SyncLevel::Applied);
    let wait = b.write("c1");
    b.push("c1", Some(wait), "200").await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    b.apply(1);
    settle().await;
    assert_eq!(b.sent(), vec![("200", Released::Applied)]);
    assert_eq!(round_trips(&b.metrics), (1, 0.03));
    let text = b.metrics.prometheus_text();
    assert!(text.contains("b2bua_repl_round_trip_seconds_bucket{peer=\"w2\",le=\"0.025\"} 0"));
    assert!(text.contains("b2bua_repl_round_trip_seconds_bucket{peer=\"w2\",le=\"0.05\"} 1"));
    assert_eq!(crate::metrics::catalogue::capacity::REPL_ROUND_TRIP.check(&text), Ok(()));
}

#[tokio::test(start_paused = true)]
async fn an_entry_whose_write_was_applied_before_it_was_queued_observes_nothing() {
    let b = at(SyncLevel::Applied);
    let wait = b.write("c1");
    b.apply(1);
    b.push("c1", Some(wait), "200").await;
    assert_eq!(b.sent(), vec![("200", Released::Applied)]);
    assert_eq!(b.metrics.repl_round_trips(PEER), None);
}

#[tokio::test(start_paused = true)]
async fn an_applied_entry_queued_behind_a_waiting_one_observes_nothing() {
    let b = at(SyncLevel::Applied);
    let first = b.write("c1");
    b.push("c1", Some(first), "ack").await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    let second = b.write("c1");
    b.apply(2);
    b.push("c1", Some(second), "bye").await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    settle().await;
    assert_eq!(b.sent(), vec![("ack", Released::Applied), ("bye", Released::Applied)]);
    assert_eq!(
        round_trips(&b.metrics),
        (1, 0.01),
        "the ACK waited 10 ms; the BYE waited for no report"
    );
}

#[tokio::test(start_paused = true)]
async fn an_entry_released_as_its_report_arrives_observes_nothing() {
    let b = at(SyncLevel::Applied);
    let wait = b.write("c1");
    b.push("c1", Some(wait), "200").await;
    settle().await;
    b.apply(1);
    b.outboxes.release("c1", Released::CallReleased).await;
    settle().await;
    assert_eq!(released(&b.metrics), only(Released::CallReleased, 1));
    assert_eq!(b.metrics.repl_round_trips(PEER), None);
}

/// The second entry's write is applied while the first one's effects run
/// for 150 ms: it reaches the head past its cap and records the cap.
#[tokio::test(start_paused = true)]
async fn an_entry_applied_behind_a_slow_one_never_records_past_the_cap() {
    let b = at(SyncLevel::Applied);
    let first = b.write("c1");
    let busy = Duration::from_millis(150);
    b.outboxes.push("c1", Some(first), b.slow_effects("ack", busy)).await;
    let second = b.write("c1");
    b.push("c1", Some(second), "bye").await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    b.apply(2);
    tokio::time::sleep(busy + Duration::from_millis(10)).await;
    settle().await;
    assert_eq!(b.sent(), vec![("ack", Released::Applied), ("bye", Released::Applied)]);
    let seen = b.metrics.repl_round_trips(PEER).expect("both observed");
    let at_cap = seen.buckets.iter().find(|(le, _)| *le == CAP.as_secs_f64()).map(|(_, n)| *n);
    assert_eq!(at_cap, Some(seen.count), "no observation past the cap: {seen:?}");
    assert_eq!((seen.count, seen.sum), (2, 0.101), "the ACK's 1 ms, then the cap");
}

#[tokio::test(start_paused = true)]
async fn an_entry_released_with_no_report_and_no_cap_observes_nothing() {
    let Bench { log, outboxes, metrics, sent, serving } = at(SyncLevel::Applied);
    let at = log.bump_put(PEER, "c1", Partition::Bak);
    let lost = HoldTarget { peer: PEER.to_string(), partition: Partition::Bak, at };
    let effects = |sent: &Sent| -> Effects {
        let sent = sent.clone();
        Box::new(move |released| {
            Box::pin(async move {
                sent.lock().unwrap().push(("200", released));
                true
            })
        })
    };
    outboxes.push("c1", Some(lost.clone()), effects(&sent)).await;
    outboxes.push("c2", Some(lost), effects(&sent)).await;
    outboxes.release("c2", Released::CallReleased).await;
    drop(serving);
    settle().await;
    let reasons: Vec<Released> = sent.lock().unwrap().iter().map(|(_, r)| *r).collect();
    assert_eq!(reasons, vec![Released::CallReleased, Released::BackupLost]);
    assert_eq!(metrics.repl_round_trips(PEER), None);
}

/// The second entry reaches the head 150 ms after its enqueue, past its cap,
/// while the first one's effects run: it records the cap, not its time in
/// the queue.
#[tokio::test(start_paused = true)]
async fn an_entry_capped_behind_a_slow_one_records_the_cap() {
    let b = at(SyncLevel::Applied);
    let first = b.write("c1");
    let never = b.write("c2");
    let busy = Duration::from_millis(150);
    b.outboxes.push("c1", Some(first), b.slow_effects("ack", busy)).await;
    b.push("c1", Some(never), "bye").await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    b.apply(1);
    tokio::time::sleep(busy + Duration::from_millis(10)).await;
    settle().await;
    assert_eq!(b.sent(), vec![("ack", Released::Applied), ("bye", Released::Capped)]);
    assert_eq!(round_trips(&b.metrics), (2, 0.101), "the ACK's 1 ms, then the cap");
}

#[tokio::test(start_paused = true)]
async fn the_off_level_counts_no_release() {
    let b = at(SyncLevel::Off);
    let wait = b.write("c1");
    b.push("c1", Some(wait), "200").await;
    b.push("c2", None, "180").await;
    assert_eq!(b.sent().len(), 2);
    assert_eq!(released(&b.metrics), only(Released::AtOnce, 0), "nothing is held under off");
}
