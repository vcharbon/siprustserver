//! **The probe decides whether a worker lives; the endpoint decides where new
//! calls go** (ADR-0050 §3). A readiness flip is no dead verdict: a live
//! worker whose endpoint reads not ready keeps its dialogs, and only its probe
//! answers say it died. An answer naming another incarnation of a worker read
//! `Alive` is the dead verdict on the process that died, so a container that
//! restarts in its pod before the probe misses enough answers is read dead
//! all the same.
//!
//! ```text
//!   alice ── proxy ──┬── b1 primary (flips not ready / restarts in place)
//!                    └── b2 backup  (holds the replica)
//! ```
//!
//! Timing axes: the flip with the worker live and its stream open, every
//! dialog request after it; the restart inside the probe's miss threshold,
//! the new process answering at the old address.

use std::time::Duration;

use failover_harness::WorkerHealth;

use crate::departure_support::{B1, B2};
use crate::inflight_resend::settle_to_one_cdr;
use crate::ringing_call_taken_over_on_departure::{
    final_at, place, replicated_deadline, ring_until_answering_keepalives, Callee, Placed,
};
use crate::stalled_worker_exits::place_probed;
use crate::swept_call_primary_returns::{
    answer, hang_up_and_settle, hang_up_quiet_and_settle, port, sent,
};

/// Past every confirmation a verdict could start: a stream's idle bound and one
/// connect.
const CONFIRMED_BY_NOW: Duration = Duration::from_secs(5);
/// A container's restart in its pod: inside the probe's first missed reply
/// window, so no miss reads the worker dead before the new process answers.
const RESTART_IN_PLACE: Duration = Duration::from_millis(300);
/// How soon the new process's answer is read: one probe round and its flight.
const NEW_PROCESS_READ_WITHIN: Duration = Duration::from_secs(3);

/// What `b1` and `b2` sent toward `to`, by sender port, in wire order.
fn workers_sent(p: &Placed, to: std::net::SocketAddr, prefix: &[u8]) -> Vec<u16> {
    let workers = [port(B1), port(B2)];
    sent(p, to, prefix).into_iter().filter(|from| workers.contains(from)).collect()
}

/// A live worker's endpoint flips not ready, not terminating, its stream open.
/// No verdict is told, and every dialog request and response of its calls
/// still reaches it: the callee's 200 and the caller's ACK of the ringing call,
/// then both BYEs. The backup takes nothing over; one CDR per call.
#[tokio::test(start_paused = true)]
async fn a_live_workers_readiness_flip_leaves_its_dialogs_with_it() {
    let mut p = place("readiness-flip-live-worker", Callee::Ringing).await;
    let hydrated = p.w_b2.metrics().repl_takeover_hydrated_total();
    p.fh.mark("b1", None, "flip", "the readiness flips not ready, the process lives");
    p.fh.flap_not_ready("b1");
    p.fh.advance(CONFIRMED_BY_NOW).await;
    assert_eq!(p.w_b2.metrics().dead_verdicts_taken_total(), 0, "a flip is no verdict");

    let before = workers_sent(&p, p.alice.addr(), b"SIP/2.0 200").len();
    let answered = answer(&mut p).await;
    assert_eq!(
        workers_sent(&p, p.alice.addr(), b"SIP/2.0 200")[before..],
        [port(B1)],
        "the primary relays the callee's 200"
    );
    assert_eq!(p.w_b2.metrics().repl_takeover_hydrated_total(), hydrated, "nothing taken over");
    assert!(!p.w_b2.serves(&p.ringing_ref), "the ringing call stays with its primary");
    assert!(p.w_b1.serves(&p.ringing_ref), "the primary serves the answered call");
    hang_up_and_settle(p, answered, &[]).await;
}

/// How long the restarted process's streams to its backup stay down: it has
/// not bootstrapped, so it has reclaimed none of its calls.
const BOOTSTRAP_HELD: Duration = Duration::from_millis(200);
/// From the heal to the restarted process's reclaim: its recovery puller's
/// next attempt and its bootstrap. The caller's BYE goes again then, as
/// Timer E's third copy does 3.5 s after the first (RFC 3261 §17.1.2.2).
const RECLAIMED_WITHIN: Duration = Duration::from_millis(1_500);

/// `b1`'s process dies and its container restarts in its pod, at its address;
/// the caller's BYE of the answered call reaches the new process before it
/// bootstrapped from its backup. The process holds no record of the call yet
/// and leaves the BYE unanswered, so no 481 ends the caller's dialog while
/// the callee's stays up: once its bootstrap reclaimed the call, the BYE's
/// next copy is answered 200, the callee gets its BYE, and every call
/// settles to one CDR.
#[tokio::test(start_paused = true)]
async fn a_bye_reaching_an_in_place_restart_before_its_reclaim_is_served_once_reclaimed() {
    let mut p = place_probed("in-place-restart-bye-before-reclaim").await;
    p.fh.mark("b1", None, "crash", "the process dies, its container restarts in its pod");
    p.w_b1.crash();
    p.fh.advance(RESTART_IN_PLACE).await;
    p.fh.partition("b1", "b2");
    p.w_b1.restart_in_place().await;
    let mut bye = p.quiet.bye().await;
    p.fh.advance(BOOTSTRAP_HELD).await;
    assert!(sent(&p, p.alice.addr(), b"SIP/2.0 481").is_empty(), "no 481 ends the caller's dialog");
    p.fh.heal("b1", "b2");
    p.fh.advance(RECLAIMED_WITHIN).await;
    let (copy, to) =
        crate::inflight_resend::last_request_sent(&p.fh, p.alice.addr(), &sip_message::Method::Bye);
    p.alice.try_send_datagram(&copy, to).await.expect("the caller's BYE goes again");

    p.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    let mut answered = answer(&mut p).await;
    let mut ringing_bye = answered.bye().await;
    p.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    ringing_bye.expect_tolerating(200, &["OPTIONS"]).await;
    p.fh.advance(Duration::from_secs(60)).await;
    for call_ref in [&p.ringing_ref, &p.quiet_ref] {
        settle_to_one_cdr(&p.fh, &[&p.alice, &p.bob], &[&p.w_b1, &p.w_b2], call_ref).await;
    }
    p.fh.tear_down().await;
}

/// `b1`'s process dies and its container restarts in its pod, at its address,
/// before the probe misses a reply window. The new process's first answer names
/// another incarnation: the dead verdict on the process that died, told to
/// `b2`. The ringing call ends at its deadline with one CANCEL and one 480,
/// and every call settles to one CDR.
#[tokio::test(start_paused = true)]
async fn an_in_place_restart_answering_inside_the_probe_threshold_is_a_dead_verdict() {
    let mut p = place_probed("in-place-restart-inside-the-threshold").await;
    let deadline = replicated_deadline(&p).await;
    p.fh.mark("b1", None, "crash", "the process dies, its container restarts in its pod");
    p.w_b1.crash();
    p.fh.advance(RESTART_IN_PLACE).await;
    p.w_b1.restart_in_place().await;
    let told =
        p.fh.pump_until(Duration::from_millis(50), NEW_PROCESS_READ_WITHIN, async || {
            p.w_b2.metrics().dead_verdicts_taken_total() == 1
        })
        .await;
    assert!(told, "the new process's answer is the dead verdict on the one that died");
    let back =
        p.fh.pump_until(Duration::from_millis(100), Duration::from_secs(30), async || {
            p.proxy.health("b1") == Some(WorkerHealth::Alive)
        })
        .await;
    assert!(back, "the restarted worker answers 200 once ready");

    ring_until_answering_keepalives(&p, deadline).await;
    p.fh.advance(Duration::from_millis(600)).await;
    p.bob.receive("CANCEL").await.respond(200, "OK").await;
    p.at_bob.respond(487, "Request Terminated").await;
    p.bob.receive("ACK").await;
    final_at(&mut p, deadline).await;
    p.fh.advance(Duration::from_secs(1)).await;
    assert_eq!(workers_sent(&p, p.bob.addr(), b"CANCEL").len(), 1, "one CANCEL");
    assert_eq!(workers_sent(&p, p.alice.addr(), b"SIP/2.0 480").len(), 1, "one 480");
    hang_up_quiet_and_settle(p, &[]).await;
}
