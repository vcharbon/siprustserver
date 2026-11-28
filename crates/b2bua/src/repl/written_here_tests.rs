//! Whether this node wrote the body it holds of a call
//! ([`ReplicatingCallStore::written_here`]): what tells a backup that served
//! a call apart from one whose primary has written the call again since its
//! reclaim (ADR-0047 D1, D7).
//!
//! ```text
//!   the backup's own write of the Element      → written here
//!   the primary's write applied over it        → not written here
//!   no Element                                 → not written here
//! ```

use sip_clock::Clock;

use super::ReplicatingCallStore;
use crate::store::{CallStore, PartitionRole, PropagateDirection, PutOpts};

const BAK: PartitionRole = PartitionRole::Backup;
const PRIMARY: &str = "w0";
const CALL: &str = "w0|c1|t";

async fn put(store: &ReplicatingCallStore, version: (i64, i64), opts: &PutOpts) {
    let (p, b) = version;
    store.put_call(BAK, PRIMARY, CALL, b"body".to_vec(), &[], 0, p, b, opts).await.unwrap();
}

/// The primary's write as the puller applies it: its sender's clock stated.
fn applied() -> PutOpts {
    PutOpts { origin_now_ms: Some(90_000), ..PutOpts::default() }
}

#[tokio::test(start_paused = true)]
async fn a_backups_own_write_is_written_here_until_the_primary_writes_over_it() {
    let store = ReplicatingCallStore::new(1, Clock::test_at(100_000));
    assert!(!store.written_here(CALL), "no Element: not written here");

    put(&store, (3, 0), &applied()).await;
    assert!(!store.written_here(CALL), "the primary's write: not written here");

    let acting = PutOpts {
        peer: Some(PRIMARY.into()),
        direction: Some(PropagateDirection::Reverse),
        ..PutOpts::default()
    };
    put(&store, (3, 1), &acting).await;
    assert!(store.written_here(CALL), "the acting backup's write: written here");

    put(&store, (4, 1), &applied()).await;
    assert!(!store.written_here(CALL), "the primary's reclaim write over it: not written here");
}
