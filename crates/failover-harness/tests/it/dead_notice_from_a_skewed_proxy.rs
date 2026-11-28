//! **A dead notice from a proxy whose wall clock is 40 s off the workers'
//! is taken, and its sweep serves the ringing call.** Both workers' clocks
//! are anchored 40 s behind the proxy's, as after a host clock step that a
//! process started earlier never follows. The caller heard the primary's
//! 100 Trying and runs no Timer B (RFC 3261 §17.1.1.2); the callee rang. The
//! primary is lost unannounced: its process ends, its membership stays. The
//! proxy reads it dead and tells its backup; the backup's stream confirms it
//! and its sweep takes the ringing call over, which ends at its replicated
//! ring deadline: the caller gets its 480, the callee its CANCEL. No clock
//! of the proxy's is compared with the backup's.
//!
//! Timing axes: the loss and the verdict at once, the ring deadline 10 s
//! after the callee's INVITE; nothing else pending; the established call of
//! the same node, quiet, is not taken over. The node returns and every call
//! settles to one CDR.

use std::time::Duration;

use failover_harness::{FailoverHarness, WorkerHealth};

use crate::departure_support::bring_up_deciding;
use crate::ringing_call_taken_over_on_departure::{
    final_at, finish, place_on, replicated_deadline, ring_deadline_decision, ring_until, Callee,
    Cluster, Placed, OFFER,
};

/// How far behind the proxy's clock, the harness's, both workers' clocks are
/// anchored: a deadline the workers state is read on the harness's clock
/// less it.
const SKEW_MS: i64 = -40_000;
/// The route's ring deadline.
const NO_ANSWER: Duration = Duration::from_secs(10);
/// Past the replication idle bound: the backup's stream confirms the
/// verdict on the lost primary within it.
const CONFIRMED_WITHIN: Duration = Duration::from_secs(3);

#[tokio::test(start_paused = true)]
async fn a_dead_notice_from_a_proxy_whose_clock_is_40_s_off_sweeps_the_ringing_call() {
    let name = "dead-notice-from-a-skewed-proxy";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"])
        .with_worker_clock_offset("b1", SKEW_MS)
        .with_worker_clock_offset("b2", SKEW_MS);
    let alice = fh.agent("alice", "127.0.0.1:5060").await;
    let bob = fh.agent("bob", "127.0.0.1:5070").await;
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, ring_deadline_decision(NO_ANSWER)).await;
    let cluster = Cluster { fh, alice, bob, proxy, w_b1, w_b2 };
    let mut p: Placed = place_on(cluster, Callee::Ringing, NO_ANSWER, Some(OFFER)).await;
    let deadline = replicated_deadline(&p).await - SKEW_MS;
    let hydrated = p.w_b2.metrics().repl_takeover_hydrated_total();

    p.fh.mark("b1", None, "crash", "the primary's process ends; its membership stays");
    p.w_b1.crash();
    p.proxy.set_health("b1", WorkerHealth::Dead);
    p.fh.advance(CONFIRMED_WITHIN).await;
    assert_eq!(p.w_b2.metrics().dead_notices_refused_total(), 0, "no notice is refused");
    assert_eq!(p.w_b2.metrics().dead_verdicts_taken_total(), 1, "the verdict is taken");
    assert_eq!(
        p.w_b2.metrics().repl_takeover_hydrated_total(),
        hydrated + 1,
        "the verdict's sweep took exactly one call over"
    );
    assert!(p.w_b2.serves(&p.ringing_ref), "the ringing call is served by the backup");
    assert!(!p.w_b2.serves(&p.quiet_ref), "the established call is not taken over");

    ring_until(&p, deadline).await;
    p.fh.advance(Duration::from_millis(600)).await;
    p.bob.receive("CANCEL").await.respond(200, "OK").await;
    p.at_bob.respond(487, "Request Terminated").await;
    p.bob.receive("ACK").await;
    final_at(&mut p, deadline).await;
    finish(p).await;
}
