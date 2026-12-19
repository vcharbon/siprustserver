//! **A call a drained worker still serves ends with one CDR when its last
//! relayed BYE meets the exit** (ADR-0031 D2). The worker's drain exits on
//! its backup holding the answered call. The caller hangs up as the process
//! exits: the proxy places her BYE on the backup, which relays it to the
//! worker, and the worker sends the callee its BYE; the callee's 200 reaches
//! the worker once its exit began and its CDR sink takes no more records. No
//! turn of the worker ends the call then, so no CDR is lost with the sink:
//! the backup takes the call over at the departure and ends it, and the call
//! has one CDR.
//!
//! ```text
//!   alice ─INVITE─▶ b2 ─▶ bob, 200, ACK; backed by b1
//!   D         b2 drains ⇒ caught_up, the call live
//!   alice ─BYE─▶ proxy ─▶ b1 ─relay─▶ b2 ─BYE─▶ bob
//!   b2 exits: its CDR sink closes; bob's 200 ─▶ b2
//!   then      b2 leaves the slice; b1 takes the call over, alice's BYE
//!             again ─▶ b1 ─▶ 200; one CDR
//! ```
//!
//! Timing axes: the worker's writes to its backup are held from the drain's
//! return, so its exit waits for the backup to read its head; the callee
//! answers the BYE at the exit's start, and the backup reads the head 300 ms
//! later, inside the exit's head-read wait.
//!
//! Beyond the failover sweep: no sweep fault ends a call across a drain's exit.

use std::time::Duration;

use failover_harness::{total_cdrs_for, FailoverHarness};

use crate::away_backup_support::{
    answered_on, bring_up, drain_caught_up, settle, ALICE, BOB, BOUNDS,
};

/// How long after the exit began the backup reads the worker's last writes:
/// inside the exit's head-read wait.
const HEAD_READ_AFTER: Duration = Duration::from_millis(300);
/// How long the cell runs once the worker left the slice: past its
/// backup's departure confirmation and sweep.
const AFTER_THE_DEPARTURE: Duration = Duration::from_secs(3);

#[tokio::test(start_paused = true)]
async fn a_relayed_bye_ending_a_call_at_the_drains_exit_leaves_one_cdr() {
    let name = "drain-exit-meets-a-relayed-bye";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, a, mut b) = bring_up(&mut fh).await;
    let mut call = answered_on(&fh, &alice, &bob, &proxy, &b).await;
    assert_eq!(call.cookie, ("b2".to_string(), "b1".to_string()), "b2 serves, b1 backs");
    drain_caught_up(&mut fh, &b).await;

    fh.hold_writes("b2", "b1");
    let mut bye = call.dialog.bye().await;
    let mut at_bob = bob.receive_tolerating("BYE", &["OPTIONS"]).await;
    fh.mark("b2", None, "exit", "the drained process exits as the callee answers the BYE");
    let answer = async {
        at_bob.respond(200, "OK").await;
        fh.advance(HEAD_READ_AFTER).await;
        fh.heal("b2", "b1");
    };
    tokio::join!(b.exit(BOUNDS), answer);
    fh.depart("b2");
    fh.advance(AFTER_THE_DEPARTURE).await;
    let (copy, to) =
        crate::inflight_resend::last_request_sent(&fh, alice.addr(), &sip_message::Method::Bye);
    alice.try_send_datagram(&copy, to).await.expect("the caller's BYE goes again");
    bye.expect_tolerating(200, &["OPTIONS"]).await;

    settle(&fh, &[&a, &b], &[&call.call_ref], &[&alice, &bob]).await;
    assert_eq!(b.cdrs_dropped_at_close(), 0, "no CDR is written once the sink closed");
    assert_eq!(total_cdrs_for(&[&a, &b], &call.call_ref), 1, "one CDR");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
