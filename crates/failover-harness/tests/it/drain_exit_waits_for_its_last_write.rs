//! **A drained worker exits once its backup read the end of a call it ended**
//! (ADR-0031 D2). The caller hangs up and the worker relays her BYE; its
//! backup applies that write. The replication link then breaks both ways, and
//! the callee's 200 ends the call: its last write waits in the worker's
//! changelog, no stream carrying it. The worker drains with no live call
//! left and leaves at the accept window, its CDR sink closed; before its
//! streams end it waits, inside its grace, for its backup to read the last
//! write. The link comes back meanwhile, the backup reads it, and the
//! worker's departure finds no copy to take over: the callee is sent one BYE,
//! the call has one CDR.
//!
//! ```text
//!   alice ─INVITE─▶ b2 ─▶ bob, 200, ACK; backed by b1
//!   alice ─BYE─▶ b2 ─BYE─▶ bob; the write applied at b1
//!   b2 ⇹ b1   the link breaks both ways
//!   bob ─200─▶ b2 ─200─▶ alice; the call's last write unsent
//!   D         b2 drains, no live call
//!   D+2.6 s   the accept window ends ⇒ quiescent; the CDR sink closes
//!   D+3.1 s   the link heals; b1 reconnects and reads the last write
//!   then      b2's streams end, it leaves the slice; b1 takes nothing over
//! ```
//!
//! Timing axes: the link breaks 100 ms after the BYE, its write applied, and
//! before the callee's 200 to its first copy, and stays broken through the drain; it heals 500 ms
//! after the drain returned, inside the grace (8 s from D). Without the wait,
//! b2 leaves with the call's last write unsent and b1's departure sweep takes
//! the ending call over and sends the BYE again.
//!
//! Beyond the failover sweep: no sweep fault breaks the link across a drain's
//! end.

use std::time::Duration;

use failover_harness::{total_cdrs_for, DrainExit, FailoverHarness};

use crate::away_backup_support::{answered_on, bring_up, drain, settle, ALICE, BOB, BOUNDS};
use crate::inflight_resend::REPLICATE;

/// How long the BYE's write takes to be applied at the backup: under T1,
/// so the callee answers the BYE's first copy.
const APPLIED: Duration = Duration::from_millis(100);
/// How long after the drain returned the link heals: inside the grace.
const HEALS_AFTER: Duration = Duration::from_millis(500);
/// How long the cell runs once the worker left the slice: past its
/// backup's departure confirmation and sweep.
const AFTER_THE_DEPARTURE: Duration = Duration::from_secs(3);

#[tokio::test(start_paused = true)]
async fn a_drained_worker_exits_once_its_backup_read_the_end_of_a_call() {
    let name = "drain-exit-waits-for-its-last-write";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, a, mut b) = bring_up(&mut fh).await;
    let mut call = answered_on(&fh, &alice, &bob, &proxy, &b).await;
    assert_eq!(call.cookie, ("b2".to_string(), "b1".to_string()), "b2 serves, b1 backs");

    let mut bye = call.dialog.bye().await;
    let mut at_bob = bob.receive_tolerating("BYE", &["OPTIONS"]).await;
    fh.advance(APPLIED).await;
    fh.partition("b2", "b1");
    at_bob.respond(200, "OK").await;
    bye.expect(200).await;
    fh.advance(REPLICATE).await;
    assert!(!b.serves(&call.call_ref), "the call ended at b2");

    let out = drain(&mut fh, &b).await;
    assert_eq!(out.exit, DrainExit::Quiescent, "no live call: {out:?}");
    fh.mark("b2", None, "exit", "the drained process exits");
    let exit_ms = fh.now_ms() as u64;
    let heal = async {
        fh.advance(HEALS_AFTER).await;
        fh.heal("b2", "b1");
    };
    tokio::join!(b.exit(BOUNDS), heal);
    fh.depart("b2");
    fh.advance(AFTER_THE_DEPARTURE).await;

    let byes_again = fh
        .sip_entries()
        .iter()
        .filter(|e| e.to == bob.addr() && e.sent_ms >= exit_ms && e.opens_with("BYE "))
        .count();
    assert_eq!(byes_again, 0, "the callee is sent no BYE again");
    settle(&fh, &[&a, &b], &[&call.call_ref], &[&alice, &bob]).await;
    assert_eq!(total_cdrs_for(&[&a, &b], &call.call_ref), 1, "one CDR, b2's");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
