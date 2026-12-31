//! A pass of the replica reap whose first bodies wait for their calls' locks:
//! the others end meanwhile, however many wait.

use std::time::Duration;

use call::Call;

use super::ENDINGS;
use crate::router::test_support::{answered, node_with, Node};
use crate::store::{CallStore, PartitionRole, PutOpts};

/// The call `cid` of `w0` in the backup partition of `n`, its body expiring a
/// second on.
async fn expiring(n: &Node, cid: &str) -> Call {
    let call = answered("w0", "w1", cid);
    let body = crate::store::envelope::placed_body(&call).unwrap();
    let (keys, opts) = (call::call_index_keys(&call), PutOpts::default());
    let (bak, r) = (PartitionRole::Backup, &call.call_ref);
    n.store.put_call(bak, "w0", r, body, &keys, 1_000, 1, 0, &opts).await.unwrap();
    call
}

fn ended(n: &Node, cid: &str) -> usize {
    n.cdr.snapshot().iter().filter(|cdr| cdr.call_ref.contains(cid)).count()
}

/// More bodies wait for a lock than endings run at a time.
#[tokio::test(start_paused = true)]
async fn bodies_whose_locks_are_held_keep_no_other_from_its_end() {
    let n = node_with("w1", |c| c.reaper_sweep_interval_sec = 1).await;
    let state = &n.core.router_ctx().state;
    n.membership.add(topology::Peer::new("w0", "w0"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut held = Vec::new();
    for nth in 0..=ENDINGS {
        let call = expiring(&n, &format!("held{nth}")).await;
        held.push(state.lock(&call.call_ref).await);
    }
    for nth in 0..ENDINGS {
        expiring(&n, &format!("free{nth}")).await;
    }
    n.membership.remove("w0");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!((ended(&n, "free"), ended(&n, "held")), (ENDINGS, 0), "the free ones end");
    drop(held);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(ended(&n, "held"), ENDINGS + 1, "the held ones end once let go");
    assert_eq!((state.active_count(), state.lock_count()), (0, 0), "nothing is left");
}
