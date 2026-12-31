//! A new call on the ref of one that ended, its first write lost to a panic: the
//! delete of the ended call went into that write (one entry a ref), so the
//! ended call's replica goes with it, and none is left for a takeover to serve.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;

use super::test_support::{cref, fast_config, fwd, one_peer, rev, supervisor_for, tick, Node};
use super::{ReplicatingCallStore, ReplicationSupervisor};
use crate::store::{CallStore, PartitionRole, PutOpts};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

const PRI: PartitionRole = PartitionRole::Primary;
const BAK: PartitionRole = PartitionRole::Backup;

fn addr(n: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9_460 + n))
}

/// Panics as a record is applied, once armed.
#[derive(Default)]
struct PanicsOnRecords(AtomicBool);

impl TurnProbe for PanicsOnRecords {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let panics = matches!(step, SharedStep::Record(_)) && self.0.load(Ordering::SeqCst);
        assert!(!panics, "probe: panic as the record is applied");
    }
}

/// A primary A and its backup B, which holds the first call on [`Self::call_ref`].
struct Pair {
    a: Node,
    b: Node,
    probe: Arc<PanicsOnRecords>,
    sup: ReplicationSupervisor,
    call_ref: String,
}

fn of_call(nth: u8, opts: PutOpts) -> PutOpts {
    PutOpts { incarnation: Some(format!("c#{nth}")), ..opts }
}

impl Pair {
    async fn new(base: u16) -> Self {
        let clock = Clock::test_at(0);
        let net = Arc::new(SimulatedReplicationNetwork::with_delay(1));
        let a = Node::spawn("A", addr(base), 1, &net, &clock).await;
        let b = Node::spawn("B", addr(base + 1), 1, &net, &clock).await;
        let probe = Arc::new(PanicsOnRecords::default());
        let peers = vec![("A".to_string(), a.addr)];
        let sup = supervisor_for("B", &b.store, &net, &clock, peers, fast_config());
        sup.set_turn_probe(TurnProbes::new(probe.clone()));
        sup.start(one_peer("A"));
        let pair = Self { a, b, probe, sup, call_ref: cref("A", "reused") };
        tick(6_000).await;
        pair.a_creates(1);
        tick(1_000).await;
        assert_eq!(pair.b_holds().await.as_deref(), Some("c#1"));
        pair
    }

    /// A writes its `nth` call on the ref, with B as its backup.
    fn a_creates(&self, nth: u8) {
        self.a.store.admit_backed(&self.call_ref);
        self.put(&self.a.store, PRI, &of_call(nth, fwd("B")));
    }

    fn put(&self, store: &ReplicatingCallStore, role: PartitionRole, opts: &PutOpts) {
        let body = opts.incarnation.clone().unwrap_or_default().into_bytes();
        let bgen = i64::from(role == BAK);
        store.write_put(role, "A", &self.call_ref, body, &[], 0, 1, bgen, opts).unwrap();
    }

    /// The first call ends at A and the second begins, both before B reads either.
    fn a_replaces_the_call(&self) {
        let ended = of_call(1, fwd("B"));
        self.a.store.write_delete(PRI, "A", &self.call_ref, &[], true, &ended).unwrap();
        self.a_creates(2);
    }

    async fn b_holds(&self) -> Option<String> {
        let body = self.b.store.get_call(BAK, "A", &self.call_ref).await.unwrap()?;
        Some(String::from_utf8(body.to_vec()).unwrap())
    }
}

/// B's handling of the second call's write panics.
#[tokio::test(start_paused = true)]
async fn a_put_whose_handling_panics_takes_the_ended_calls_replica_with_it() {
    let pair = Pair::new(0).await;
    pair.probe.0.store(true, Ordering::SeqCst);
    pair.a_replaces_the_call();
    tick(1_000).await;
    assert_eq!(pair.b_holds().await, None, "the ended call is not left to a takeover");
    assert!(pair.a.store.unbacked(&pair.call_ref), "the second call has no backup");
    pair.sup.shutdown();
}

/// B's takeover copy wrote the first call last, so what that call is owed is
/// paid at B: its body is handed to the reap, as behind a write that applies.
#[tokio::test(start_paused = true)]
async fn the_ended_call_a_takeover_copy_wrote_is_still_settled() {
    let pair = Pair::new(2).await;
    pair.put(&pair.b.store, BAK, &of_call(1, rev("A")));
    pair.probe.0.store(true, Ordering::SeqCst);
    pair.a_replaces_the_call();
    tick(1_000).await;
    assert_eq!(pair.b_holds().await, None);
    let settled: Vec<_> = pair.b.store.take_displaced().iter().map(|body| body.to_vec()).collect();
    assert_eq!(settled, [b"c#1".to_vec()]);
    pair.sup.shutdown();
}

/// A's serving of the second call's write panics, and A gives its backup up. The
/// next call on the ref is backed up as any other.
#[tokio::test(start_paused = true)]
async fn a_backup_given_up_takes_the_ended_calls_replica_with_it() {
    let pair = Pair::new(4).await;
    pair.a_replaces_the_call();
    pair.a.store.abandon_backup("B", &pair.call_ref);
    tick(1_000).await;
    assert_eq!(pair.b_holds().await, None, "the ended call is not left to a takeover");
    pair.a_creates(3);
    tick(1_000).await;
    assert_eq!(pair.b_holds().await.as_deref(), Some("c#3"));
    pair.sup.shutdown();
}
