//! **A drain that ran to its grace waits for its backup to read the endings
//! the grace made** (ADR-0031 D2). The backup applies the call's writes, but
//! none of its reports reaches the worker once the call is set up, so the
//! worker reads the call as held by no peer and its drain runs to the grace,
//! which ends the call off the wire with its CDR. The link is broken both ways
//! by then and the backup's stream from the worker idled out: the ending is on
//! no stream. The link heals 100 ms after the drain returned. The worker, its
//! CDR sink closed, waits for its backup to read its changelog head; the
//! backup reconnects and reads the ending, and the worker's departure finds
//! no copy to take over: the caller's and the callee's BYEs are answered 481,
//! the call has one CDR.
//!
//! ```text
//!   b1 ⇢ b2   b1's reports held, b1 having reported before
//!   alice ─INVITE─▶ b2 ─▶ bob, 200, ACK; b1 applies the call's writes
//!   D         b2 drains; no peer reported holding the call
//!   D+5 s     the link breaks both ways; b1's stream from b2 idles out
//!   D+8 s     the grace ends the call off the wire, its CDR; b2's drain
//!             returns once the ending left
//!   +100 ms   the link heals; b1 reconnects and reads the ending
//!   then      b2 exits and leaves the slice; b1 takes nothing over
//!   alice ─BYE─▶ b1 ─▶ 481; bob ─BYE─▶ b1 ─▶ 481
//! ```
//!
//! Timing axes, from the drain's latch D: b1's reports held from before the
//! call to the heal; the link broken from D+5 s, past b1's idle bound (2 s)
//! before the grace; the heal 100 ms after the drain returned, inside the
//! drained close's wait for the head read (`B2BUA_DRAIN_HEAD_READ_MS`, 3 s)
//! and past the grace, where that wait no longer reads the grace.
//!
//! Beyond the failover sweep: no sweep fault breaks the link across a drain's
//! grace.

use std::time::Duration;

use failover_harness::{total_cdrs_for, DrainExit, FailoverHarness, PeerLink};

use crate::away_backup_support::{answered_on, bring_up, settle, ALICE, BOB, BOUNDS, GRACE};

/// How long before the grace the link breaks both ways: past the backup's
/// idle bound (2 s), so its stream from the worker is closed at the grace.
const CUT_BEFORE_THE_GRACE: Duration = Duration::from_secs(3);
/// How long after the drain returned the link heals.
const HEALS_AFTER_THE_DRAIN: Duration = Duration::from_millis(100);

#[tokio::test(start_paused = true)]
async fn a_drain_that_ran_to_its_grace_exits_once_its_backup_read_the_endings() {
    let name = "drain-grace-ending-read-after-the-grace";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, a, mut b) = bring_up(&mut fh).await;
    fh.stall("b1", "b2");
    let mut call = answered_on(&fh, &alice, &bob, &proxy, &b).await;
    assert_eq!(call.cookie, ("b2".to_string(), "b1".to_string()), "b2 serves, b1 backs");
    assert!(a.scan_backed_up("b2").contains(&call.call_ref), "b1 applied the call");

    fh.withdraw_routing("b2");
    let latched = fh.now_ms();
    let mut pending = fh.begin_drain_pending(&b, BOUNDS);
    let cut_at = latched + (GRACE - CUT_BEFORE_THE_GRACE).as_millis() as i64;
    let mut cut = false;
    let out = loop {
        if let Some(out) = pending.poll() {
            break out;
        }
        if !cut && fh.now_ms() >= cut_at {
            fh.partition("b2", "b1");
            cut = true;
        }
        fh.advance(Duration::from_millis(100)).await;
    };
    assert_eq!(out.exit, DrainExit::GracePeersBehind, "no peer reported holding: {out:?}");
    assert_eq!(out.residual, 1, "the call no peer holds");
    let cdrs = b.cdr_records().iter().filter(|r| r.call_ref == call.call_ref).count();
    assert_eq!(cdrs, 1, "b2 wrote the call's CDR at the grace");

    fh.mark("b2", None, "exit", "the drained process exits");
    let heal = async {
        fh.advance(HEALS_AFTER_THE_DRAIN).await;
        fh.heal("b2", "b1");
    };
    tokio::join!(b.exit(BOUNDS), heal);
    fh.depart("b2");
    let departed = fh
        .pump_until(Duration::from_millis(100), Duration::from_secs(10), async || {
            a.peer_link("b2") == PeerLink::Parked
        })
        .await;
    assert!(departed, "b1 confirms b2's departure");
    assert_eq!(a.metrics().repl_takeover_hydrated_total(), 0, "b1 takes no ended call over");

    let mut bye = call.dialog.bye().await;
    bye.expect(481).await;
    let mut bye = call.bob_dialog.bye().await;
    bye.expect(481).await;
    settle(&fh, &[&a, &b], &[&call.call_ref], &[&alice, &bob]).await;
    assert_eq!(total_cdrs_for(&[&a, &b], &call.call_ref), 1, "one CDR, b2's");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
