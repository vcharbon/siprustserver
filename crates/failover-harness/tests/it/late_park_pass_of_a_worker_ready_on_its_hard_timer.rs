//! **A worker ready on its bootstrap hard timer serves a call its late park
//! pass has not reached by reclaiming it on demand.** A restarted worker cut
//! off from its backup reads Ready when its hard timer runs out (ADR-0011 X5),
//! with no reclaim asked, and the proxy reads it alive. Once the cut heals, its
//! first catch-up asks the bulk reclaim, whose park pass runs while the worker
//! serves. A request the proxy routes to it mid-pass reclaims its call on
//! demand, and the backup's takeover copy stands down on the worker's write:
//! one node serves the call (ADR-0055 §8).
//!
//! ```text
//!   an answered call on P, backed up on S
//!   P crashes and leaves the slice; the caller's re-INVITE reaches S, which
//!   takes the call over: a takeover copy
//!   P's replication with S is cut; P reboots at a new address, is published,
//!   reads ready on its 10 s hard timer and the proxy reads it alive
//!   each turn of P's router loop costs 300 ms; the cut heals; P's first
//!   catch-up from S asks the bulk reclaim
//!   the caller hangs up as the reclaim is asked: the BYE reaches P mid-pass,
//!   which reclaims the call, answers the BYE and BYEs the callee once
//!   S's copy stands down and sends nothing; one CDR
//! ```
//!
//! The timing axes: the heal comes after the proxy read P alive, nothing
//! in-dialog is sent between P's ready and the heal, and S holds the takeover
//! copy, its re-INVITE round ended, when the heal comes. P's park pass ends
//! several paced turns after the ask; the BYE leaves as the reclaim is asked
//! and reaches P before the pass ends, which is asserted, not assumed.
//!
//! Beyond the failover sweep: a worker whose bulk reclaim runs after it read
//! ready.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua_harness::Pace;
use failover_harness::{total_cdrs_for, FailoverHarness, ReplicatedB2buaSut, WorkerHealth};
use sip_message::generators::InDialogMethod;
use sip_proxy::health::HealthProbeConfig;

use crate::departure_support::{spawn_workers_deciding, B1, B2, PROXY};
use crate::inflight_resend::{REANSWER, REOFFER};
use crate::new_call_acceptance::{answered, call_ref_of};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const PROBE: &str = "127.0.0.1:5099";
/// The pullers' bootstrap hard timer (`PullerConfig::default`).
const HARD_TIMER: Duration = Duration::from_secs(10);
/// What each turn of the restarted worker's router loop costs: a probe that
/// waits out the turn in progress, another turn and its own is still answered
/// inside its reply window.
const PER_TURN: Duration = Duration::from_millis(300);
/// How often the test reads the cluster while the reclaim runs.
const STEP: Duration = Duration::from_millis(50);

/// The BYEs the proxy sent the worker at `addr` so far.
fn byes_to(fh: &FailoverHarness, addr: SocketAddr) -> usize {
    fh.sip_entries().iter().filter(|e| e.to == addr && e.opens_with("BYE ")).count()
}

/// The distinct BYEs the worker at `addr` sent so far, a retransmission
/// counted with its original.
fn byes_from(fh: &FailoverHarness, addr: SocketAddr) -> usize {
    let entries = fh.sip_entries();
    let sent = entries.iter().filter(|e| e.from == addr && e.opens_with("BYE "));
    sent.map(|e| e.raw.clone()).collect::<HashSet<_>>().len()
}

#[tokio::test(start_paused = true)]
async fn a_worker_ready_on_its_hard_timer_reclaims_on_demand_a_call_its_late_park_pass_holds() {
    let name = "late-park-pass-of-a-worker-ready-on-its-hard-timer";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let workers = [("b1", B1.parse().unwrap()), ("b2", B2.parse().unwrap())];
    let cadence = HealthProbeConfig::default();
    let proxy = fh.spawn_proxy_with_probe_cadence(PROXY, PROBE, &workers, cadence).await;
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (mut w_b1, mut w_b2) = spawn_workers_deciding(&mut fh, decision).await;
    fh.advance(Duration::from_millis(cadence.interval_ms + cadence.timeout_ms)).await;
    assert_eq!(proxy.health("b1"), Some(WorkerHealth::Alive));
    assert_eq!(proxy.health("b2"), Some(WorkerHealth::Alive));

    let (mut dialog, _bob_dialog, (pri, bak)) = answered(&fh, &alice, &bob, &proxy).await;
    let (primary, backup): (&mut ReplicatedB2buaSut, &ReplicatedB2buaSut) =
        if pri == "b1" { (&mut w_b1, &w_b2) } else { (&mut w_b2, &w_b1) };
    let call_ref = call_ref_of(&fh, backup, &pri).await;
    fh.mark(&pri, None, "crash", "the primary dies and leaves the slice");
    primary.crash();
    fh.depart(&pri);
    let mut round = dialog.request(InDialogMethod::Invite, Some(REOFFER)).await;
    let mut at_bob = bob.receive_tolerating("INVITE", &["OPTIONS"]).await;
    at_bob.respond(200, "OK").with_sdp(REANSWER).await;
    round.expect_tolerating(200, &["OPTIONS"]).await;
    dialog.ack(None).await;
    bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    assert!(backup.serves(&call_ref), "{bak} took the call over on the re-INVITE: a takeover copy");

    fh.partition(&pri, &bak);
    fh.mark(&pri, None, "reboot", "restart empty at a new address, cut off from the backup");
    let new_addr = primary.reboot().await;
    fh.note_worker_rebound(&pri, new_addr);
    fh.readmit(&pri, new_addr);
    let alive = fh
        .pump_until(Duration::from_millis(100), HARD_TIMER * 3, async || {
            primary.is_ready() && proxy.health(&pri) == Some(WorkerHealth::Alive)
        })
        .await;
    assert!(alive, "the restarted primary reads ready on its hard timer and the proxy alive");
    assert_eq!(
        primary.metrics().repl_bootstrap_seeded_total(),
        0,
        "no bulk reclaim is asked while the backup is cut off"
    );

    let pace = fh.turn_points().router_pace().clone();
    pace.set(&pri, Pace::PerTurn(PER_TURN));
    fh.heal(&pri, &bak);
    let asked = fh
        .pump_until(STEP, Duration::from_secs(30), async || {
            primary.metrics().repl_bootstrap_seeded_total() > 0
        })
        .await;
    assert!(asked, "the restarted primary asks its bulk reclaim once the cut heals");
    assert_eq!(primary.metrics().repl_reclaim_scanned(), 0, "its park pass has not ended");

    let mut bye = dialog.bye().await;
    let mut byes_mid_pass = 0;
    let parked = fh
        .pump_until(STEP, Duration::from_secs(30), async || {
            let ended = primary.metrics().repl_reclaim_scanned() > 0;
            if !ended {
                byes_mid_pass = byes_to(&fh, new_addr);
            }
            ended
        })
        .await;
    assert!(parked, "the restarted primary's park pass ends");
    assert_eq!(byes_mid_pass, 1, "the caller's BYE reaches the restarted primary mid-pass");

    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    assert!(!backup.serves(&call_ref), "the backup's copy stood down");
    let backup_addr = backup.sip_addr();
    pace.set(&pri, Pace::Free);
    let drained = fh
        .settle_terminal(async || {
            w_b1.memory_clean()
                && w_b2.memory_clean()
                && !w_b1.holds_any_trace(&call_ref).await
                && !w_b2.holds_any_trace(&call_ref).await
        })
        .await;
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert!(drained, "the call drains cleanly, no trace of it left");
    assert_eq!(byes_from(&fh, new_addr), 1, "the restarted primary BYEs the callee once");
    assert_eq!(byes_from(&fh, backup_addr), 0, "the backup's copy sends no BYE");
    assert_eq!(total_cdrs_for(&[&w_b1, &w_b2], &call_ref), 1, "the call's one CDR");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
}
