//! **A caller's BYE routed to the backup of a primary withdrawn from the
//! cluster while its process runs.** The orchestrator removes the primary's
//! endpoint (ADR-0031 case 3b): the proxy forgets it and routes the call's
//! traffic to the backup, and the backup's departure waits on its own stream,
//! which still hears the primary. The caller's BYE reaches the backup, which
//! takes nothing over: it relays the datagram unchanged to the primary, which
//! answers along the top Via (RFC 3261 §18.2.2) and ends the call with its one
//! CDR.
//!
//! ```text
//!   alice ─▶ proxy ─▶ P ─▶ bob; established, replicated to B
//!   P withdrawn, its process up: the proxy routes the call to B
//!   alice ─BYE─▶ proxy ─▶ B ─relay─▶ P ─BYE─▶ bob; 200 ─▶ P
//!   P ─200─▶ proxy ─▶ alice; one CDR, written by P
//! ```
//!
//! Timing axes: the BYE leaves 1 s after the withdrawal; the stream carries
//! the primary's frames throughout, so the backup's departure never confirms.
//! No dependence on in-order draining.
//!
//! Beyond the failover sweep: a withdrawn primary whose process runs.

use std::time::Duration;

use failover_harness::assert_call_fully_released;

use crate::discharged_call_dropped_by_its_primary::{establish, hang_up_and_settle, Established};

#[tokio::test(start_paused = true)]
async fn a_caller_bye_routed_to_the_backup_of_a_withdrawn_primary_is_served_by_the_primary() {
    let name = "bye-relayed-to-a-withdrawn-primary";
    let Established { mut fh, alice, bob, proxy, w_b1, w_b2, pri_ord, call_ref, mut dialog } =
        establish(name).await;
    let (primary, backup) = if pri_ord == "b1" { (&w_b1, &w_b2) } else { (&w_b2, &w_b1) };
    let hydrated = backup.metrics().repl_takeover_hydrated_total();
    fh.withdraw(&pri_ord);
    fh.advance(Duration::from_secs(1)).await;
    assert!(primary.serves(&call_ref), "the withdrawn primary's process still serves the call");

    let nodes = [primary, backup];
    let (drained, cdrs) =
        hang_up_and_settle(&fh, &alice, &bob, &mut dialog, &nodes, &call_ref).await;
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the backup took nothing over: it heard the primary"
    );
    assert_eq!(cdrs, 1, "the primary's end is the call's one CDR");
    let by_primary = primary.cdr_records().into_iter().filter(|r| r.call_ref == call_ref).count();
    assert_eq!(by_primary, 1, "written by the primary");
    assert!(drained, "both nodes hold nothing of the call");
    assert_call_fully_released(&nodes, &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
