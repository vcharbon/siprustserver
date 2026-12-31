//! A replica a backup drops leaves the store as if it had never been stored.

use super::*;

const REF: &str = "w0|c|t";
const BAK: PartitionRole = PartitionRole::Backup;

/// A backup's store holding call `c#1` of `w0`, its takeover copy's write
/// waiting for `w0`.
fn backing() -> ReplicatingCallStore {
    let store = ReplicatingCallStore::new(1, Clock::test_at(0));
    put(&store, "c#1");
    assert_eq!(store.changelog().peer_len("w0", Partition::Pri), 1, "a write waits for w0");
    store
}

fn put(store: &ReplicatingCallStore, incarnation: &str) {
    let opts = PutOpts {
        peer: Some("w0".into()),
        direction: Some(PropagateDirection::Reverse),
        incarnation: Some(incarnation.into()),
        ..PutOpts::default()
    };
    store.write_put(BAK, "w0", REF, b"b".to_vec(), &["idx".into()], 0, 1, 1, &opts).unwrap();
}

/// No body, no index and no count are left, nor the write waiting for the
/// primary, which would reach it as the delete of its live call; the primary
/// may offer the call again.
#[tokio::test(start_paused = true)]
async fn a_dropped_replica_leaves_nothing_and_may_be_offered_again() {
    let store = backing();

    store.drop_replica(REF, "w0", Some("c#1"));

    assert!(store.get_call(BAK, "w0", REF).await.unwrap().is_none());
    assert_eq!(store.get_index("idx").await.unwrap(), None);
    assert_eq!(store.backup_held(), 0);
    assert_eq!(store.changelog().peer_len("w0", Partition::Pri), 0, "nothing goes to w0");
    put(&store, "c#1");
    assert!(store.get_call(BAK, "w0", REF).await.unwrap().is_some(), "stored again");
}

#[tokio::test(start_paused = true)]
async fn another_call_on_the_ref_stays() {
    let store = backing();
    store.drop_replica(REF, "w0", Some("c#2"));
    assert!(store.get_call(BAK, "w0", REF).await.unwrap().is_some());
    assert_eq!(store.backup_held(), 1);
}
