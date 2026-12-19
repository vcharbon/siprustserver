//! **A restarted worker reads not ready until its bulk reclaim has parked its
//! partition.** The park pass runs a batch per router turn, and the router
//! answers the proxy's probes between two batches. Until the pass ends the
//! worker answers them NotReady (ADR-0050 §2), so the proxy routes nothing to
//! it, new calls and in-dialog requests alike, while its writes reach the
//! backup's takeover copies (ADR-0055 §8).
//!
//! ```text
//!   an answered call on P, backed up on S
//!   P crashes and leaves the slice; the caller's re-INVITE reaches S, which
//!   takes the call over: a takeover copy
//!   P reboots at a new address and is published; each turn of its router
//!   loop costs 300 ms, so its park pass spans the proxy's probes
//!   the caller hangs up as P's reclaim starts: the proxy routes her BYE to S
//!   every probe P answers before its park pass ends reads NotReady: the
//!   proxy never reads P alive before then
//!   S answers the BYE, the callee once; P reads ready and alive after
//! ```
//!
//! The timing axes: the probe runs every second with a 1.6 s reply window;
//! P's reclaim is asked on its first catch-up from S, and its park pass ends
//! several paced turns later, past at least one probe; the BYE leaves as the
//! reclaim is asked. The probe answered during the pass is asserted, not
//! assumed.
//!
//! Beyond the failover sweep: the readiness a restarted worker reports while
//! its bulk reclaim runs.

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
/// What each turn of the restarted worker's router loop costs: a probe that
/// waits out the turn in progress, another turn and its own is still answered
/// inside its reply window.
const PER_TURN: Duration = Duration::from_millis(300);
/// How often the test reads the cluster while the reclaim runs.
const STEP: Duration = Duration::from_millis(50);

/// The answers the worker at `addr` sent the proxy's probe so far.
fn probe_answers(fh: &FailoverHarness, addr: std::net::SocketAddr) -> usize {
    let probe = PROBE.parse().unwrap();
    fh.sip_entries().iter().filter(|e| e.from == addr && e.to == probe).count()
}

#[tokio::test(start_paused = true)]
async fn a_restarted_worker_reads_not_ready_until_its_park_pass_ends() {
    let name = "restarted-worker-not-ready-through-its-park-pass";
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

    // ── an answered call; its primary crashes and leaves the slice ──────────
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

    // ── the primary reboots, paced, and is published ────────────────────────
    let pace = fh.turn_points().router_pace().clone();
    pace.set(&pri, Pace::PerTurn(PER_TURN));
    fh.mark(&pri, None, "reboot", "restart empty at a new address, router paced");
    let new_addr = primary.reboot().await;
    fh.note_worker_rebound(&pri, new_addr);
    fh.readmit(&pri, new_addr);
    let asked = fh
        .pump_until(STEP, Duration::from_secs(30), async || {
            primary.metrics().repl_bootstrap_seeded_total() > 0
        })
        .await;
    assert!(asked, "the restarted primary asks its bulk reclaim");
    assert_eq!(primary.metrics().repl_reclaim_scanned(), 0, "its park pass has not ended");

    // ── the caller hangs up as the reclaim starts ───────────────────────────
    let mut bye = dialog.bye().await;
    let answers_at_ask = probe_answers(&fh, new_addr);
    let mut alive_mid_pass = false;
    let parked = fh
        .pump_until(STEP, Duration::from_secs(30), async || {
            let ended = primary.metrics().repl_reclaim_scanned() > 0;
            alive_mid_pass |= !ended && proxy.health(&pri) == Some(WorkerHealth::Alive);
            ended
        })
        .await;
    assert!(parked, "the restarted primary's park pass ends");
    assert!(
        probe_answers(&fh, new_addr) > answers_at_ask,
        "the restarted primary answers a probe while its park pass runs"
    );
    assert!(!alive_mid_pass, "the proxy reads the restarted primary alive before its pass ends");

    // ── the BYE is served once; the primary reads ready after its pass ──────
    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    let byes_to_the_restarted =
        fh.sip_entries().iter().filter(|e| e.to == new_addr && e.opens_with("BYE ")).count();
    assert_eq!(byes_to_the_restarted, 0, "the proxy routes the BYE to the backup alone");
    pace.set(&pri, Pace::Free);
    let alive = fh
        .pump_until(Duration::from_millis(100), Duration::from_secs(10), async || {
            primary.is_ready() && proxy.health(&pri) == Some(WorkerHealth::Alive)
        })
        .await;
    assert!(alive, "the restarted primary reads ready and alive once its pass ended");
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
    assert_eq!(total_cdrs_for(&[&w_b1, &w_b2], &call_ref), 1, "the call's one CDR");
    fh.assert_sip_rfc_clean(name);
}
