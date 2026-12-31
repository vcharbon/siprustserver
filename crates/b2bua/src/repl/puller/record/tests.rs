//! What a delete whose handling panics leaves, by whose copy it ends.

use std::sync::Arc;

use repl_net::frame::{Op, Partition, Watermark};
use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;

use super::Record;
use crate::metrics::B2buaMetrics;
use crate::repl::puller::apply::ApplyMode;
use crate::repl::{DeleteStated, Puller, PullerConfig, ReplicatingCallStore};
use crate::store::{CallStore, PartitionRole, PutOpts};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

struct PanicsOnEveryRecord;

impl TurnProbe for PanicsOnEveryRecord {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        assert!(!matches!(step, SharedStep::Record(_)), "probe: panic as the record is applied");
    }
}

/// Whether `w1` still holds `call_ref`, stored at `(1, bgen)`, once the delete
/// of it that states no answer panicked on the flow of `partition`.
async fn outlives_its_delete(partition: Partition, call_ref: &str, bgen: i64) -> bool {
    let store = ReplicatingCallStore::new(1, Clock::test_at(0));
    let (puller, _status) = Puller::new_at(
        "w0",
        "w1",
        partition,
        "127.0.0.1:9".parse().unwrap(),
        Arc::new(SimulatedReplicationNetwork::with_delay(1)),
        store.clone(),
        PullerConfig::fast_test(),
        Watermark::new(0, 0),
        B2buaMetrics::new(),
    );
    let puller = puller.with_turn_probe(TurnProbes::new(Arc::new(PanicsOnEveryRecord)));
    let (role, primary, mode) = match partition {
        Partition::Bak => (PartitionRole::Backup, "w0", ApplyMode::Forward),
        Partition::Pri => (PartitionRole::Primary, "w1", ApplyMode::Reverse),
    };
    let opts = PutOpts::default();
    store.put_call(role, primary, call_ref, b"b".to_vec(), &[], 0, 1, bgen, &opts).await.unwrap();
    let delete = Record {
        op: Op::Delete,
        partition,
        call_ref: call_ref.into(),
        version: (1, 0),
        body_ttl_ms: 0,
        origin_now_ms: 0,
        indexes: Vec::new(),
        body: None,
        stated: DeleteStated::default(),
        incarnation: None,
    };
    puller.take_record(&delete, mode, true).await;
    store.get_call(role, primary, call_ref).await.unwrap().is_some()
}

/// The primary alone wrote the copy, so no answer is given on it here: the
/// call it ended is not taken over.
#[tokio::test(start_paused = true)]
async fn a_backup_drops_a_copy_it_never_wrote() {
    assert!(!outlives_its_delete(Partition::Bak, "w0|c|t", 0).await);
}

/// A takeover copy wrote it, and may have answered the caller on it.
#[tokio::test(start_paused = true)]
async fn a_backup_keeps_a_copy_it_wrote() {
    assert!(outlives_its_delete(Partition::Bak, "w0|c|t", 1).await);
}

/// The call is this node's, and its parties end it.
#[tokio::test(start_paused = true)]
async fn a_primary_keeps_its_own_call() {
    assert!(outlives_its_delete(Partition::Pri, "w1|c|t", 1).await);
}
