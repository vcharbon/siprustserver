//! What a write made from a version read before leaves: the backup's later
//! write as it is, the live copy at its own counters and the change log where
//! it was; or the next version, when the backup wrote nothing since.

use std::sync::Arc;

use sip_clock::Clock;

use super::*;
use crate::metrics::B2buaMetrics;
use crate::repl::ReplicatingCallStore;
use crate::router::test_support::answered;
use crate::store::{CallTopology, PutOpts};

/// A primary holding a live call it wrote once, its backup's counter at `b`.
fn primary(b: i64) -> (CallState, Arc<ReplicatingCallStore>, Call) {
    let repl = Arc::new(ReplicatingCallStore::new(1, Clock::test_at(1_000_000)));
    let state = CallState::new("w0", B2buaMetrics::new()).with_replication(repl.clone());
    let call = answered("w0", "w1", "read");
    state.create(call.clone(), Some(CallTopology::new("w0", "w1", 1, b)));
    state.flush(&state.held(&call.call_ref), &call);
    (state, repl, call)
}

/// The backup's write of `call` at `(p, b)` reaches the store.
fn backup_writes(repl: &ReplicatingCallStore, call: &Call, (p, b): (i64, i64)) {
    let copy = CallTopology::new("w0", "w1", p, b);
    let body = envelope::encode(&call::MsgpackCodec::new(), Some(&copy), call).unwrap();
    let incarnation = Some(call.incarnation().to_string());
    let opts = PutOpts { incarnation, origin_now_ms: Some(999_000), ..PutOpts::default() };
    let (pri, keys) = (PartitionRole::Primary, call::call_index_keys(call));
    repl.write_put(pri, "w0", &call.call_ref, body, &keys, 600_000, p, b, &opts).unwrap();
}

fn stored_vector(state: &CallState, call: &Call) -> (i64, i64) {
    let (copy, _) = state.own_record(&call.call_ref).expect("stored");
    copy.topology.expect("a replicated call").vector()
}

#[test]
fn a_write_the_backup_made_since_the_read_stands() {
    let (state, repl, call) = primary(1);
    backup_writes(&repl, &call, (1, 2));
    let head = repl.changelog().head();
    let held = state.try_lock(&call.call_ref).expect("free");
    let refused = state.write_unless_backup_wrote(&held, call.clone(), None);
    assert!(matches!(refused, Err(StoreError::BackupWroteSince)), "{refused:?}");
    assert_eq!(stored_vector(&state, &call), (1, 2), "the backup's write");
    let live = state.topology(&call.call_ref).expect("live");
    assert_eq!(live.vector(), (1, 1), "the live copy counts no write");
    assert_eq!(repl.changelog().head(), head, "nothing is propagated");
}

#[test]
fn a_record_the_backup_left_alone_is_written_at_the_next_version() {
    let (state, repl, call) = primary(1);
    let head = repl.changelog().head();
    let held = state.try_lock(&call.call_ref).expect("free");
    let written = state.write_unless_backup_wrote(&held, call.clone(), None);
    assert!(written.expect("written"), "logged");
    assert_eq!(stored_vector(&state, &call), (2, 1));
    let live = state.topology(&call.call_ref).expect("live");
    assert_eq!((live.vector(), live.stamp()), ((2, 1), (1, 1)), "the call itself is unchanged");
    assert_ne!(repl.changelog().head(), head, "the write is propagated");
}

/// A body and its clock offset are of one write; an expired body is absent.
#[tokio::test(start_paused = true)]
async fn a_record_is_read_with_its_own_offset() {
    let (state, repl, call) = primary(0);
    let offset = || state.own_record(&call.call_ref).map(|(_, skew)| skew);
    assert_eq!(offset(), Some(0), "written here");
    backup_writes(&repl, &call, (1, 1));
    assert_eq!(offset(), Some(1_000), "written on the backup's clock");
    tokio::time::advance(std::time::Duration::from_secs(601)).await;
    assert_eq!(offset(), None, "expired");
}
