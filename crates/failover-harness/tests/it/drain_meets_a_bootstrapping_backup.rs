//! **A primary draining while its returned backup still bootstraps waits for
//! that bootstrap, up to its grace** (ADR-0031 D2, ADR-0055 §3). b2's calls
//! are backed up on b3; b3 restarts and returns, listed not ready, and b2
//! drains before b3 has received them. The drain's caught-up exit waits for
//! b3's Backup flow to report holding every live call: a bootstrap done
//! inside the grace carries every call; one not done by the grace leaves the
//! calls no peer holds to the drain's backstop, which ends each off the wire
//! with its CDR.
//!
//! ```text
//!   inside   x1..x3 on b2 backed by b3 · b3 restarts, returns behind a
//!            slow link from b2 (2 s to bootstrap) · b2 drains ⇒ caught_up
//!            once b3 holds the three, inside the grace · b2 exits ·
//!            BYEs ─▶ b3 ─▶ 200
//!   past     as inside, nothing from b2 reaches b3 · b2 drains to its grace
//!            ⇒ grace_peers_behind, three CDRs, no SIP · b2 exits · b3's
//!            stream ends and confirms the departure · the link heals · the
//!            caller's and the callee's BYEs ─▶ b3 ─▶ 481
//!   healed   as past, the link heals before b3 confirms the departure:
//!            while b2 still runs, or the instant it exits · what the stalled
//!            stream held reaches b3 · the BYEs ─▶ b3 ─▶ 481, one CDR each
//!   reached  b3 receives the three calls, then nothing it sends reaches b2:
//!            no report of them · b2 drains to its grace and ends the calls
//!            off the wire, three CDRs · b2 exits, its endings on the slow
//!            link, delivered behind its exit · b3 reads the stream to its
//!            end, then the link heals · the BYEs ─▶ b3 ─▶ 481, one CDR each
//!   after    as reached, the link breaks both ways 3 s before the grace ·
//!            b3's stream from b2 idles out · b2 ends the calls at its grace,
//!            the endings on no stream · the link heals 100 ms after the
//!            drain returned · b3 reconnects and reads them before b2 exits ·
//!            the BYEs
//!            ─▶ b3 ─▶ 481, one CDR each
//! ```
//!
//! In `reached` the link heals only once b3 read b2's stream to its end:
//! healed while the endings are still in flight, b3's held reports reach the
//! exited b2 and reset the stream, and the endings not yet delivered are lost
//! (ADR-0031 appendix, Residuals).
//!
//! Every call writes one CDR.
//!
//! Beyond the failover sweep: a rollout step that does not wait for the
//! previous worker's readiness.

use std::time::Duration;

use failover_harness::{total_cdrs_for, DrainExit, FailoverHarness, PeerLink};

use crate::away_backup_support::{
    answered_with, caller_hangs_up, drain, exits, settle, Answered, ALICE, BOB, BOUNDS, GRACE,
};
use crate::three_worker_support::{
    bring_up_three, call_id_owned_by, drain_clean, published_once_ready, returns_listed_not_ready,
};

/// How late each of b2's frames reaches the returned b3, under the puller's
/// idle bound. The fabric delivers a stream's frames one after the other, so
/// b3's return takes five of them: the Reclaim flow's catch-up `Noop`, then
/// the Backup flow's three calls and its `Noop`, 2 s in all.
const FLOW_DELAY_MS: u64 = 400;

/// The least a drain started 200 ms into b3's return waits for its bootstrap.
const BOOTSTRAP_WAIT: Duration = Duration::from_millis(1_500);

/// Three calls on b2 backed by b3, then b3 restarts gracefully and returns
/// listed not ready, its flows from b2 held back by `hold`.
async fn b3_returns_behind(
    name: &str,
    hold: impl FnOnce(&mut FailoverHarness),
) -> (
    FailoverHarness,
    scenario_harness::Agent,
    scenario_harness::Agent,
    failover_harness::ProxySut,
    [failover_harness::ReplicatedB2buaSut; 3],
    Vec<Answered>,
) {
    let mut fh = FailoverHarness::new(name, &["b1", "b2", "b3"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, b1, b2, mut b3) = bring_up_three(&mut fh).await;
    let all = ["b1", "b2", "b3"];
    let mut calls = Vec::new();
    for i in 0..3 {
        let id = call_id_owned_by("b2", "b3", &all, &format!("{name}-x{i}"));
        let call = answered_with(&fh, &alice, &bob, &proxy, &b2, Some(&id)).await;
        assert_eq!(call.cookie, ("b2".to_string(), "b3".to_string()));
        calls.push(call);
    }

    drain_clean(&mut fh, &b3).await;
    exits(&mut fh, &mut b3).await;
    hold(&mut fh);
    returns_listed_not_ready(&mut fh, &mut b3).await;
    fh.advance(Duration::from_millis(200)).await;
    assert!(!b3.is_ready(), "b3's bootstrap is in flight");
    assert!(b3.scan_backed_up("b2").is_empty(), "b3 holds none of b2's calls yet");
    (fh, alice, bob, proxy, [b1, b2, b3], calls)
}

#[tokio::test(start_paused = true)]
async fn a_primarys_drain_waits_for_its_returned_backups_bootstrap() {
    let name = "drain-waits-for-the-backups-bootstrap";
    let (mut fh, alice, bob, proxy, [b1, mut b2, b3], mut calls) =
        b3_returns_behind(name, |fh| fh.delay("b2", "b3", FLOW_DELAY_MS)).await;

    let out = drain(&mut fh, &b2).await;
    assert_eq!(out.exit, DrainExit::CaughtUp, "b3's bootstrap carried every call: {out:?}");
    assert!(
        out.elapsed >= BOOTSTRAP_WAIT && out.elapsed < GRACE,
        "the drain waited for the bootstrap, inside its grace: {out:?}"
    );
    let held = b3.scan_backed_up("b2");
    assert!(calls.iter().all(|c| held.contains(&c.call_ref)), "b3 holds every call: {held:?}");
    exits(&mut fh, &mut b2).await;
    fh.heal("b2", "b3");
    published_once_ready(&mut fh, &b3, &proxy).await;

    for call in &mut calls {
        caller_hangs_up(&mut call.dialog, &bob).await;
    }
    let refs: Vec<&str> = calls.iter().map(|c| c.call_ref.as_str()).collect();
    let nodes = [&b1, &b2, &b3];
    settle(&fh, &nodes, &refs, &[&alice, &bob]).await;
    for r in refs {
        assert_eq!(total_cdrs_for(&nodes, r), 1, "one CDR for {r}");
    }
    fh.assert_sip_rfc_clean(name);
    drop(proxy);
}

#[tokio::test(start_paused = true)]
async fn calls_a_returned_backup_has_not_received_by_the_grace_are_ended_off_the_wire() {
    let name = "drain-grace-before-the-backups-bootstrap";
    let (mut fh, alice, bob, proxy, [b1, mut b2, b3], mut calls) =
        b3_returns_behind(name, |fh| fh.stall("b2", "b3")).await;

    let t0 = fh.now_ms();
    let out = drain(&mut fh, &b2).await;
    assert_eq!(out.exit, DrainExit::GracePeersBehind, "b3 never reported holding: {out:?}");
    assert_eq!(out.residual, 3, "the three calls no peer holds");
    for call in &calls {
        let cdrs = b2.cdr_records().iter().filter(|r| r.call_ref == call.call_ref).count();
        assert_eq!(cdrs, 1, "b2 wrote {}'s CDR at the grace", call.call_ref);
    }
    let sent_by_b2 = fh
        .sip_entries()
        .iter()
        .filter(|e| e.from == b2.sip_addr() && e.sent_ms >= t0 as u64)
        .count();
    assert_eq!(sent_by_b2, 0, "the drain ends the calls off the wire");
    exits(&mut fh, &mut b2).await;
    let departed = fh
        .pump_until(Duration::from_millis(100), Duration::from_secs(10), async || {
            b3.peer_link("b2") == PeerLink::Parked
        })
        .await;
    assert!(departed, "b3's stream from the exited b2 ends and confirms its departure");
    fh.heal("b2", "b3");
    published_once_ready(&mut fh, &b3, &proxy).await;

    for call in &mut calls {
        let mut bye = call.dialog.bye().await;
        bye.expect(481).await;
        let mut bye = call.bob_dialog.bye().await;
        bye.expect(481).await;
    }
    let refs: Vec<&str> = calls.iter().map(|c| c.call_ref.as_str()).collect();
    let nodes = [&b1, &b2, &b3];
    settle(&fh, &nodes, &refs, &[&alice, &bob]).await;
    for r in refs {
        assert_eq!(total_cdrs_for(&nodes, r), 1, "one CDR for {r}, the drain's");
    }
    fh.assert_sip_rfc_clean(name);
    drop(proxy);
}

/// The `past` case, the stalled link healing before b3 confirms b2's
/// departure: `before_exit` heals it while b2 still runs after its drain,
/// otherwise at the instant b2 exits. The calls the drain ended off the wire
/// stay ended: b3 takes none of them over.
async fn ended_off_the_wire_then_healed(name: &str, before_exit: bool) {
    let (mut fh, alice, bob, proxy, [b1, mut b2, b3], mut calls) =
        b3_returns_behind(name, |fh| fh.stall("b2", "b3")).await;

    let out = drain(&mut fh, &b2).await;
    assert_eq!(out.exit, DrainExit::GracePeersBehind, "b3 never reported holding: {out:?}");
    assert_eq!(out.residual, 3, "the three calls no peer holds");
    if before_exit {
        fh.heal("b2", "b3");
        fh.advance(Duration::from_millis(500)).await;
        exits(&mut fh, &mut b2).await;
    } else {
        fh.depart("b2");
        fh.mark("b2", None, "crash", "the drained process exits");
        b2.crash();
        fh.heal("b2", "b3");
        fh.advance(Duration::from_millis(300)).await;
    }
    published_once_ready(&mut fh, &b3, &proxy).await;
    assert_eq!(b3.metrics().repl_takeover_hydrated_total(), 0, "b3 takes no ended call over");

    for call in &mut calls {
        let mut bye = call.dialog.bye().await;
        bye.expect(481).await;
        let mut bye = call.bob_dialog.bye().await;
        bye.expect(481).await;
    }
    let refs: Vec<&str> = calls.iter().map(|c| c.call_ref.as_str()).collect();
    let nodes = [&b1, &b2, &b3];
    settle(&fh, &nodes, &refs, &[&alice, &bob]).await;
    for r in refs {
        assert_eq!(total_cdrs_for(&nodes, r), 1, "one CDR for {r}, the drain's");
    }
    fh.assert_sip_rfc_clean(name);
    drop(proxy);
}

#[tokio::test(start_paused = true)]
async fn calls_ended_off_the_wire_stay_ended_when_the_link_heals_before_the_exit() {
    ended_off_the_wire_then_healed("drain-grace-healed-before-the-exit", true).await;
}

#[tokio::test(start_paused = true)]
async fn calls_ended_off_the_wire_stay_ended_when_the_link_heals_at_the_exit() {
    ended_off_the_wire_then_healed("drain-grace-healed-at-the-exit", false).await;
}

#[tokio::test(start_paused = true)]
async fn calls_ended_off_the_wire_whose_copies_reached_the_backup_stay_ended() {
    let name = "drain-grace-copies-reached-the-report-did-not";
    let (mut fh, alice, bob, proxy, [b1, mut b2, b3], mut calls) =
        b3_returns_behind(name, |fh| fh.delay("b2", "b3", FLOW_DELAY_MS)).await;
    let all_landed = fh
        .pump_until(Duration::from_millis(50), Duration::from_secs(5), async || {
            b3.scan_backed_up("b2").len() == calls.len()
        })
        .await;
    assert!(all_landed, "b3 receives the three calls");
    fh.stall("b3", "b2");

    let out = drain(&mut fh, &b2).await;
    assert_eq!(out.exit, DrainExit::GracePeersBehind, "b3 never reported holding: {out:?}");
    let held = b3.scan_backed_up("b2");
    assert!(calls.iter().all(|c| held.contains(&c.call_ref)), "b3 holds every copy: {held:?}");
    for call in &calls {
        let cdrs = b2.cdr_records().iter().filter(|r| r.call_ref == call.call_ref).count();
        assert_eq!(cdrs, 1, "b2 wrote {}'s CDR at the grace", call.call_ref);
    }
    exits(&mut fh, &mut b2).await;
    let departed = fh
        .pump_until(Duration::from_millis(100), Duration::from_secs(10), async || {
            b3.peer_link("b2") == PeerLink::Parked
        })
        .await;
    assert!(departed, "b3 reads b2's stream to its end and confirms its departure");
    fh.heal("b2", "b3");
    published_once_ready(&mut fh, &b3, &proxy).await;

    for call in &mut calls {
        let mut bye = call.dialog.bye().await;
        bye.expect(481).await;
        let mut bye = call.bob_dialog.bye().await;
        bye.expect(481).await;
    }
    let refs: Vec<&str> = calls.iter().map(|c| c.call_ref.as_str()).collect();
    let nodes = [&b1, &b2, &b3];
    settle(&fh, &nodes, &refs, &[&alice, &bob]).await;
    for r in refs {
        assert_eq!(total_cdrs_for(&nodes, r), 1, "one CDR for {r}, the drain's");
    }
    fh.assert_sip_rfc_clean(name);
    drop(proxy);
}

/// How long before the grace the link breaks both ways: past b3's idle bound
/// (2 s), so its stream from b2 is closed when the grace ends the calls.
const CUT_BEFORE_THE_GRACE: Duration = Duration::from_secs(3);
/// How long after the drain returned at its grace the link heals.
const HEALS_AFTER_THE_DRAIN: Duration = Duration::from_millis(100);

/// The `after` case: the calls' endings, written at the grace while no stream
/// carries them, reach b3 before b2's streams end, so b3's departure takes
/// none of them over. Timing axes, from the drain's latch D: the link breaks
/// at D+5 s, b3 holding every call and none of its reports reaching b2; the
/// grace ends the calls at D+8 s and the drain returns once their endings
/// left; the link heals 100 ms later, while b2 waits
/// after its CDR close for its peers to read its changelog head.
#[tokio::test(start_paused = true)]
async fn calls_ended_at_the_grace_stay_ended_when_the_link_heals_just_after_it() {
    let name = "drain-grace-healed-after-the-grace";
    let (mut fh, alice, bob, proxy, [b1, mut b2, b3], mut calls) =
        b3_returns_behind(name, |fh| fh.delay("b2", "b3", FLOW_DELAY_MS)).await;
    let all_landed = fh
        .pump_until(Duration::from_millis(50), Duration::from_secs(5), async || {
            b3.scan_backed_up("b2").len() == calls.len()
        })
        .await;
    assert!(all_landed, "b3 receives the three calls");
    fh.stall("b3", "b2");

    fh.withdraw_routing("b2");
    let latched = fh.now_ms();
    let mut pending = fh.begin_drain_pending(&b2, BOUNDS);
    let cut_at = latched + (GRACE - CUT_BEFORE_THE_GRACE).as_millis() as i64;
    let mut cut = false;
    let out = loop {
        if let Some(out) = pending.poll() {
            break out;
        }
        if !cut && fh.now_ms() >= cut_at {
            fh.partition("b2", "b3");
            cut = true;
        }
        fh.advance(Duration::from_millis(100)).await;
    };
    assert_eq!(out.exit, DrainExit::GracePeersBehind, "b3 never reported holding: {out:?}");
    assert_eq!(out.residual, 3, "the three calls no peer holds");
    fh.mark("b2", None, "exit", "the drained process exits");
    let heal = async {
        fh.advance(HEALS_AFTER_THE_DRAIN).await;
        fh.heal("b2", "b3");
    };
    tokio::join!(b2.exit(BOUNDS), heal);
    fh.depart("b2");
    published_once_ready(&mut fh, &b3, &proxy).await;
    assert_eq!(b3.metrics().repl_takeover_hydrated_total(), 0, "b3 takes no ended call over");

    for call in &mut calls {
        let mut bye = call.dialog.bye().await;
        bye.expect(481).await;
        let mut bye = call.bob_dialog.bye().await;
        bye.expect(481).await;
    }
    let refs: Vec<&str> = calls.iter().map(|c| c.call_ref.as_str()).collect();
    let nodes = [&b1, &b2, &b3];
    settle(&fh, &nodes, &refs, &[&alice, &bob]).await;
    for r in refs {
        assert_eq!(total_cdrs_for(&nodes, r), 1, "one CDR for {r}, the drain's");
    }
    fh.assert_sip_rfc_clean(name);
    drop(proxy);
}
