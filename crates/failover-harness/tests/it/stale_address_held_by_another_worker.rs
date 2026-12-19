//! **A primary's replication address now held by another worker.** The
//! primary dies and its name record goes stale on the address a third worker
//! now listens at, so the backup's puller, pulling the primary, connects to
//! that worker. A pull request names the server it expects: the third worker
//! refuses it, the backup reads the primary's stream ended with no frame, and
//! the proxy's dead verdict is confirmed (ADR-0047 D1). The caller's BYE,
//! routed to the backup, is served there, and the call ends with one CDR.
//!
//! ```text
//!   alice ─▶ proxy ─▶ b1 ─▶ bob; established, backed up on b2
//!   b1 dies; b1's replication address resolves to b3's listener
//!   proxy reads b1 dead ─▶ b2: one connect at once ─▶ b3 refuses the pull naming b1 ─▶ confirmed
//!   alice ─BYE─▶ proxy ─▶ b2 ─▶ bob; 200; b1 leaves the slice; one CDR
//! ```
//!
//! Timing axes: the address moves at the death, before the backup's first
//! reconnect; the verdict lands once the proxy's probe reads the primary
//! dead; the BYE once the verdict confirmed. No dependence on in-order
//! draining.
//!
//! Beyond the failover sweep: a stale name record, which no sweep fault makes.

use std::time::Duration;

use failover_harness::{total_cdrs_for, FailoverHarness, WorkerHealth};

use crate::away_backup_support::{answered_with, caller_hangs_up, settle, ALICE, BOB};
use crate::three_worker_support::{bring_up_three, call_id_owned_by};

/// How long the proxy's probe takes to read a node killed unannounced dead.
fn probe_reads_dead_after() -> Duration {
    sip_proxy::health::HealthProbeConfig::default().verdict_within()
}
/// Past the verdict's one connect and the refused stream's end.
const CONFIRMED_WITHIN: Duration = Duration::from_millis(500);

#[tokio::test(start_paused = true)]
async fn a_pull_reaching_another_worker_at_the_primarys_address_is_refused_and_the_verdict_confirmed(
) {
    let name = "stale-address-held-by-another-worker";
    let mut fh = FailoverHarness::new(name, &["b1", "b2", "b3"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut b1, b2, b3) = bring_up_three(&mut fh).await;
    let call_id = call_id_owned_by("b1", "b2", &["b1", "b2", "b3"], "stale-address");
    let mut call = answered_with(&fh, &alice, &bob, &proxy, &b1, Some(&call_id)).await;
    assert_eq!(call.cookie, ("b1".to_string(), "b2".to_string()), "b1 serves, b2 backs up");
    assert!(b2.scan_one_backed_up("b1").await.is_some(), "the call reached its backup");

    fh.mark("b1", None, "crash", "kill (unannounced)");
    b1.crash();
    fh.readdress("b1", "b3");
    fh.advance(probe_reads_dead_after()).await;
    fh.mark("b1", None, "health", "the proxy's probe reads it dead");
    proxy.set_health("b1", WorkerHealth::Dead);
    fh.advance(CONFIRMED_WITHIN).await;
    assert_eq!(b2.metrics().dead_verdicts_taken_total(), 1, "the verdict is told");
    assert_eq!(b2.metrics().dead_verdicts_unconfirmed_total(), 0, "nothing refuted it");

    caller_hangs_up(&mut call.dialog, &bob).await;
    fh.depart("b1");
    let nodes = [&b1, &b2, &b3];
    settle(&fh, &nodes, &[&call.call_ref], &[&alice, &bob]).await;
    assert_eq!(total_cdrs_for(&nodes, &call.call_ref), 1, "one CDR");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
