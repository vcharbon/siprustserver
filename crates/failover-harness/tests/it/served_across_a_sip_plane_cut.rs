//! **A call served across a cut of the SIP plane alone.** Every datagram
//! addressed to the primary is lost except the backup's; what the primary sends
//! crosses, and the replication plane is whole. The proxy reads the primary
//! dead, as its unanswered probe would, and tells the backup, whose stream still hears the primary: the
//! verdict takes nothing over. The caller's BYE, routed to the backup, is
//! relayed unchanged to the primary, and so is the callee's 200, which the
//! proxy cannot hand the primary; the primary answers the caller along the top
//! Via (RFC 3261 §18.2.2) and the call ends with one CDR, the primary's.
//!
//! ```text
//!   alice ─▶ proxy ─▶ P ─▶ bob; established, replicated to B
//!   cut: nothing reaches P but from B; the proxy reads P dead, B's stream hears P
//!   alice ─BYE─▶ proxy ─▶ B ─relay─▶ P ─BYE─▶ proxy ─▶ bob
//!   bob ─200─▶ proxy ─▶ B ─relay─▶ P; P ─200─▶ proxy ─▶ alice; one CDR
//! ```
//!
//! Axes: the cut is one direction, towards the primary, sparing the backup's
//! hop; the BYE leaves 1 s after the proxy reads the primary dead, its
//! verdict refuted. No dependence on in-order draining.
//!
//! Beyond the failover sweep: a cut of one plane, one direction.

use std::time::Duration;

use failover_harness::{assert_call_fully_released, WorkerHealth};

use crate::discharged_call_dropped_by_its_primary::{establish, hang_up_and_settle, Established};

#[tokio::test(start_paused = true)]
async fn a_call_whose_primary_takes_sip_only_from_its_backup_ends_on_the_primary() {
    let name = "served-across-a-sip-plane-cut";
    let Established { mut fh, alice, bob, proxy, w_b1, w_b2, pri_ord, call_ref, mut dialog } =
        establish(name).await;
    let (primary, backup) = if pri_ord == "b1" { (&w_b1, &w_b2) } else { (&w_b2, &w_b1) };
    let hydrated = backup.metrics().repl_takeover_hydrated_total();

    let (pri_sip, bak_sip) = (primary.sip_addr(), backup.sip_addr());
    fh.cut_signalling_inbound(&pri_ord, pri_sip, &[bak_sip]);
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_secs(1)).await;
    assert_eq!(backup.metrics().dead_verdicts_taken_total(), 1, "the proxy's verdict is told");
    assert_eq!(backup.metrics().dead_verdicts_unconfirmed_total(), 1, "the stream refutes it");
    assert!(primary.serves(&call_ref), "the cut primary still serves the call");

    let nodes = [primary, backup];
    let (drained, cdrs) =
        hang_up_and_settle(&fh, &alice, &bob, &mut dialog, &nodes, &call_ref).await;
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the backup took nothing over: its stream hears the primary"
    );
    assert_eq!(cdrs, 1, "the primary's end is the call's one CDR");
    let by_primary = primary.cdr_records().into_iter().filter(|r| r.call_ref == call_ref).count();
    assert_eq!(by_primary, 1, "written by the primary");
    assert!(drained, "both nodes hold nothing of the call");
    assert_call_fully_released(&nodes, &call_ref).await;
    fh.restore_signalling(&pri_ord, pri_sip);
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
