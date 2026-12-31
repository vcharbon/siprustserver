//! A replicated record whose handling panics costs its own call only: the
//! records behind it are applied off the same stream, and no copy the record
//! left stale passes for a current one.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use repl_net::frame::Partition;
use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;
use tokio::sync::mpsc;

use crate::repl::test_support::{
    cref, fast_config, fwd, one_peer, rev, supervisor_for, tick, Node,
};
use crate::repl::{ReplicatingCallStore, ReplicationSupervisor};
use crate::router::ReplCommand;
use crate::store::{CallStore, PartitionRole};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// Well under the supervisor's reconcile period, which respawns a puller.
const ON_ONE_STREAM: u64 = 1_000;

fn addr(n: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9_400 + n))
}

/// Panics on the records of one call from its `nth` on.
struct PanicsOnRecord {
    call_ref: String,
    spared: AtomicUsize,
}

impl PanicsOnRecord {
    fn from_the(nth: usize, call_ref: &str) -> TurnProbes {
        let spared = AtomicUsize::new(nth - 1);
        TurnProbes::new(Arc::new(Self { call_ref: call_ref.into(), spared }))
    }
}

impl TurnProbe for PanicsOnRecord {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        if !matches!(step, SharedStep::Record(call_ref) if call_ref == self.call_ref) {
            return;
        }
        let spared =
            self.spared.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        assert!(spared.is_ok(), "probe: panic as the record is applied");
    }
}

/// `puller`'s supervisor, pulling from the peer `ordinal` at `at` under
/// `probe`, and the commands it hands its router.
fn pulling(
    puller: &str,
    store: &ReplicatingCallStore,
    net: &Arc<SimulatedReplicationNetwork>,
    clock: &Clock,
    (ordinal, at): (&str, SocketAddr),
    probe: TurnProbes,
) -> (ReplicationSupervisor, mpsc::UnboundedReceiver<ReplCommand>) {
    let peers = vec![(ordinal.to_string(), at)];
    let sup = supervisor_for(puller, store, net, clock, peers, fast_config());
    let (tx, rx) = mpsc::unbounded_channel();
    sup.set_repl_sink(tx);
    sup.set_turn_probe(probe);
    sup.start(one_peer(ordinal));
    (sup, rx)
}

async fn put(store: &ReplicatingCallStore, call_ref: &str, version: i64) {
    let body = format!("v{version}").into_bytes();
    let role = PartitionRole::Primary;
    store.put_call(role, "A", call_ref, body, &[], 0, version, 0, &fwd("B")).await.unwrap();
}

async fn held(store: &ReplicatingCallStore, role: PartitionRole, call_ref: &str) -> Option<String> {
    let body = store.get_call(role, "A", call_ref).await.unwrap()?;
    Some(String::from_utf8(body.to_vec()).unwrap())
}

/// The backup holds the call behind the one whose record panics, and its
/// primary counts that one alone as having no backup.
#[tokio::test(start_paused = true)]
async fn a_backup_applies_the_records_behind_one_that_panics() {
    let clock = Clock::test_at(0);
    let net = Arc::new(SimulatedReplicationNetwork::with_delay(1));
    let a = Node::spawn("A", addr(0), 1, &net, &clock).await;
    let b = Node::spawn("B", addr(1), 1, &net, &clock).await;
    let (bad, next) = (cref("A", "bad"), cref("A", "next"));
    let probe = PanicsOnRecord::from_the(1, &bad);
    let (sup, _rx) = pulling("B", &b.store, &net, &clock, ("A", a.addr), probe);
    tick(6_000).await;
    assert!(sup.is_current("A"), "the stream is up");

    put(&a.store, &bad, 1).await;
    put(&a.store, &next, 1).await;
    tick(ON_ONE_STREAM).await;

    let backup = PartitionRole::Backup;
    assert_eq!(held(&b.store, backup, &next).await.as_deref(), Some("v1"), "the next call");
    assert_eq!(held(&b.store, backup, &bad).await, None);
    assert!(a.store.unbacked(&bad), "its primary knows it has no backup");
    assert!(!a.store.unbacked(&next));
    assert!(a.store.changelog().flow_caught_up("B", Partition::Bak), "nothing holds the flow");
    sup.shutdown();
}

/// A scan that meets the record goes on to its end: the flow is current with
/// every other call.
#[tokio::test(start_paused = true)]
async fn a_scan_goes_on_past_a_record_that_panics() {
    let clock = Clock::test_at(0);
    let net = Arc::new(SimulatedReplicationNetwork::with_delay(1));
    let a = Node::spawn("A", addr(2), 1, &net, &clock).await;
    let b = Node::spawn("B", addr(3), 1, &net, &clock).await;
    let calls: Vec<String> = (0..5).map(|i| cref("A", &format!("c{i}"))).collect();
    for call_ref in &calls {
        put(&a.store, call_ref, 1).await;
    }
    let probe = PanicsOnRecord::from_the(1, &calls[2]);
    let (sup, _rx) = pulling("B", &b.store, &net, &clock, ("A", a.addr), probe);
    tick(6_000).await;

    assert!(a.store.changelog().flow_caught_up("B", Partition::Bak), "the scan caught up");
    for call_ref in &calls {
        let copy = held(&b.store, PartitionRole::Backup, call_ref).await;
        assert_eq!(copy.is_some(), *call_ref != calls[2], "{call_ref}");
        assert_eq!(a.store.unbacked(call_ref), *call_ref == calls[2], "{call_ref}");
    }
    sup.shutdown();
}

/// The copy of an earlier write goes with the later write that panics: a
/// backup never serves a call from a copy its primary wrote past.
#[tokio::test(start_paused = true)]
async fn a_backup_keeps_no_copy_older_than_a_record_that_panics() {
    let clock = Clock::test_at(0);
    let net = Arc::new(SimulatedReplicationNetwork::with_delay(1));
    let a = Node::spawn("A", addr(4), 1, &net, &clock).await;
    let b = Node::spawn("B", addr(5), 1, &net, &clock).await;
    let bad = cref("A", "bad");
    let probe = PanicsOnRecord::from_the(2, &bad);
    let (sup, _rx) = pulling("B", &b.store, &net, &clock, ("A", a.addr), probe);
    tick(6_000).await;
    put(&a.store, &bad, 1).await;
    tick(ON_ONE_STREAM).await;
    assert_eq!(held(&b.store, PartitionRole::Backup, &bad).await.as_deref(), Some("v1"));

    put(&a.store, &bad, 2).await;
    tick(ON_ONE_STREAM).await;

    assert_eq!(held(&b.store, PartitionRole::Backup, &bad).await, None, "the stale copy is gone");
    assert!(a.store.unbacked(&bad), "its primary knows it has no backup");
    assert_eq!(held(&a.store, PartitionRole::Primary, &bad).await.as_deref(), Some("v2"));
    sup.shutdown();
}

/// The delete of an answered call that panics leaves no copy to take over.
#[tokio::test(start_paused = true)]
async fn a_backup_keeps_no_copy_of_an_answered_call_whose_delete_panics() {
    let clock = Clock::test_at(0);
    let net = Arc::new(SimulatedReplicationNetwork::with_delay(1));
    let a = Node::spawn("A", addr(6), 1, &net, &clock).await;
    let b = Node::spawn("B", addr(7), 1, &net, &clock).await;
    let (bad, next) = (cref("A", "bad"), cref("A", "next"));
    let probe = PanicsOnRecord::from_the(2, &bad);
    let (sup, _rx) = pulling("B", &b.store, &net, &clock, ("A", a.addr), probe);
    tick(6_000).await;
    put(&a.store, &bad, 1).await;
    tick(ON_ONE_STREAM).await;

    a.store.write_delete(PartitionRole::Primary, "A", &bad, &[], true, &fwd("B")).unwrap();
    put(&a.store, &next, 1).await;
    tick(ON_ONE_STREAM).await;

    assert_eq!(held(&b.store, PartitionRole::Backup, &bad).await, None, "the ended call is gone");
    assert_eq!(held(&b.store, PartitionRole::Backup, &next).await.as_deref(), Some("v1"));
    sup.shutdown();
}

/// A node taking its calls back never loses one to its record: each call of
/// the scan is held here, and one its backup writes later is handed to the
/// router, whose own turn of the call reads the record.
#[tokio::test(start_paused = true)]
async fn a_returning_primary_takes_every_call_back_past_a_record_that_panics() {
    let clock = Clock::test_at(0);
    let net = Arc::new(SimulatedReplicationNetwork::with_delay(1));
    let b = Node::spawn("B", addr(8), 1, &net, &clock).await;
    let a = Node::spawn("A", addr(9), 2, &net, &clock).await;
    let (backup, primary) = (PartitionRole::Backup, PartitionRole::Primary);
    let (scanned, bad) = (cref("A", "scanned"), cref("A", "bad"));
    let later = cref("A", "later");
    for call_ref in [&bad, &scanned] {
        let body = b"v1".to_vec();
        b.store.put_call(backup, "A", call_ref, body, &[], 0, 1, 1, &rev("A")).await.unwrap();
    }
    let probe = PanicsOnRecord::from_the(1, &bad);
    let (sup, mut rx) = pulling("A", &a.store, &net, &clock, ("B", b.addr), probe);
    tick(ON_ONE_STREAM).await;
    for call_ref in [&bad, &scanned] {
        assert_eq!(held(&a.store, primary, call_ref).await.as_deref(), Some("v1"), "{call_ref}");
    }
    assert!(matches!(rx.try_recv(), Ok(ReplCommand::ReclaimAll)), "the calls are taken back");

    for call_ref in [&bad, &later] {
        let body = b"v2".to_vec();
        b.store.put_call(backup, "A", call_ref, body, &[], 0, 1, 2, &rev("A")).await.unwrap();
    }
    tick(ON_ONE_STREAM).await;
    for call_ref in [&bad, &later] {
        assert_eq!(held(&a.store, primary, call_ref).await.as_deref(), Some("v2"), "{call_ref}");
        let handed = rx.try_recv();
        assert!(
            matches!(&handed, Ok(ReplCommand::ReclaimCall(taken)) if taken == call_ref),
            "{call_ref}: {handed:?}"
        );
    }
    sup.shutdown();
}
