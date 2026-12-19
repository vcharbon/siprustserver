//! A call the primary ended with a BYE, then the primary rebooted: the
//! reclaim resurrects nothing and probes no dialog.

#![allow(non_snake_case)]

use crate::call_terminate_on_backup::*;
use failover_harness::{assert_call_fully_over, ReplicatedB2buaSut};
use std::time::Duration;

// =============================================================================
// C12 — BYE processed by the PRIMARY, then the primary reboots: does it emit an
// in-dialog OPTIONS keepalive for that (already-terminated) call? (The case you
// asked about — it was NOT covered by C1–C11, all of which terminate on the
// backup.) The terminal delete (`RemoveCall`) propagates to the backup over the
// LIVE replication stream before the crash, so the reboot reclaims NOTHING for
// this call → no resurrection → no spurious in-dialog OPTIONS. Asserts exactly
// that (fully over, one CDR, limiter released once).
//
// NOTE ON THE BUGGY VARIANT: the endurance-shaped failure (the delete is killed
// *before* it replicates → backup keeps a stale `Active` body → reboot reclaims
// a zombie that keepalives a dead call) could not be constructed with the current
// fabric primitives: `partition`/`Cut` are keyed on the workers' *listen*
// addresses, but the live puller stream uses an ephemeral local addr, so those
// faults block only *new* connects — the in-flight delete still drains over the
// existing stream. Reproducing the buggy variant needs a new harness primitive
// that drops in-flight frames on the source's crash (or a `Cut` keyed on the live
// stream, not the listen addr). This cell pins the benign (and correct) behaviour
// as a guard.
// =============================================================================
#[tokio::test(start_paused = true)]
async fn c12_bye_on_primary__then_reboot__no_resurrection() {
    let Established {
        mut fh,
        alice,
        bob,
        proxy,
        store,
        lh: _lh,
        mut w_b1,
        mut w_b2,
        primary_ord,
        bak_ord: _b,
        call_ref,
        mut dialog,
        bob_dialog: _bd,
    } = establish("cterm-c12-bye-primary-then-reboot").await;

    // alice BYEs → routed to the (healthy) primary → bob 200 → alice 200. The
    // primary discharges (CDR + limiter release + RemoveCall) and replicates the
    // delete to the backup over the live stream.
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    let _ = &alice;
    fh.advance(Duration::from_millis(500)).await;

    // NON-VACUITY GUARD: the delete reached the backup, so the reboot has nothing
    // stale to reclaim. (If this ever flips to "still holds", the buggy-variant
    // resurrection is now reachable here and the rest of the cell must catch it.)
    {
        let backup = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
        assert!(
            !backup.holds_any_trace(&call_ref).await,
            "C12 precondition: the primary-processed BYE's delete must replicate to \
             the backup before reboot (else a stale Active replica is reclaimable)",
        );
    }

    {
        let (primary, backup): (&mut ReplicatedB2buaSut, &ReplicatedB2buaSut) =
            if primary_ord == "b1" { (&mut w_b1, &w_b2) } else { (&mut w_b2, &w_b1) };
        crash_primary(primary, backup, &primary_ord, &proxy);
    }
    fh.advance(Duration::from_millis(300)).await;
    {
        let (primary, backup): (&mut ReplicatedB2buaSut, &ReplicatedB2buaSut) =
            if primary_ord == "b1" { (&mut w_b1, &w_b2) } else { (&mut w_b2, &w_b1) };
        reboot_and_reclaim(&mut fh, primary, backup, &primary_ord, &proxy).await;
    }

    // The rebooted primary must reclaim nothing for this call and emit no in-dialog
    // OPTIONS for it. Settle past keepalive_interval + timeout and assert.
    let _ = fh
        .settle_terminal(async || {
            store.stats().current_total == 0
                && w_b1.memory_clean()
                && w_b2.memory_clean()
                && !w_b1.holds_any_trace(&call_ref).await
                && !w_b2.holds_any_trace(&call_ref).await
        })
        .await;
    // Keep alice/bob reading their sockets for a few seconds past the terminal so
    // any SIP still in flight at teardown (a relayed final response, a redundant
    // in-dialog BYE the owner 481s, a retransmit toward a silent peer) is delivered
    // and consumed — never dropped into an about-to-close endpoint ("lost in
    // transit") or left unread (a queueLeak at bind close).
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&[&w_b1, &w_b2], &call_ref, &store).await;
    fh.tear_down().await;
}
