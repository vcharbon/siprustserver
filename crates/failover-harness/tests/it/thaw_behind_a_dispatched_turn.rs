//! **Turns the dispatcher took before a freeze, run after the thaw.** The
//! primary freezes with the callee's 200 and its first copy dispatched to the
//! call's queue and not yet run: the worker took the 200, and its turn waits
//! at its commit for the node to run again; the copy waits behind it. The
//! backup takes the ringing call over on a later copy and sets it up. At the
//! thaw the backup's stream sends its takeover write, then answers the
//! catch-up; the two turns reach their landing once the call's backup caught
//! up, ahead of the turn that meets the takeover write. Each lands nothing
//! over the backup's write, so the caller is answered once and the call lives
//! on.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ b1 ─INVITE─▶ bob, 180 back; replicated to b2
//!   F         b1's running time stops; bob's 200, then its first copy at
//!             F+0.5 s, reach b1's router, dispatched to the call's queue;
//!             then b1's router and both stream directions stop
//!   F+3 s     the proxy reads b1 dead
//!   F+3.5 s   bob's 2xx copy ─▶ proxy ─▶ b2, held until b2 confirms on the
//!             silent stream; taken over, 200 ─▶ alice, ACK ─▶ bob
//!   F+8 s     b1 thaws with the streams back; b2's takeover write, then
//!             its catch-up answer; the two dispatched turns land nothing
//!   the caller is answered once, the call lives to her BYE, one CDR
//! ```
//!
//! Timing axes, from the freeze F: the running time stops first and the
//! router 20 ms after the first copy, once it dispatched both events: the
//! harness's way to stop a worker between a dispatch and its run. The freeze
//! lasts 8 s, past the backup's confirmation; the heal comes with the thaw,
//! inside the catch-up bound. The verdict does not depend on in-order
//! draining: the takeover write is in the primary's store before the
//! catch-up is answered, whichever dispatched turn runs first.
//!
//! Beyond the failover sweep: no sweep fault freezes a worker alone.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua_harness::Pace;
use failover_harness::{FailoverHarness, WorkerHealth};

use crate::departure_support::{bring_up_deciding, call_id_placed_on};
use crate::inflight_resend::{settle_to_one_cdr, REPLICATE};
use crate::thaw_after_a_takeover::{advance_to, answers_to, requests_to, ANSWER, OFFER, T1};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const PRIMARY: &str = "b1";
const BACKUP: &str = "b2";
/// From the callee's first 2xx copy to the router's stop: the router
/// dispatches it meanwhile.
const DISPATCHED_FOR: Duration = Duration::from_millis(20);
/// When the proxy reads the frozen primary dead, after the freeze.
const READ_DEAD_AT: Duration = Duration::from_millis(3_000);
/// When the primary thaws, after the freeze.
const THAWS_AT: Duration = Duration::from_millis(8_000);
/// How long the cell runs on after the thaw.
const AFTER_THAW: Duration = Duration::from_millis(3_000);

#[tokio::test(start_paused = true)]
async fn answers_dispatched_before_the_freeze_land_nothing_over_the_takeover() {
    let name = "thaw-behind-a-dispatched-turn";
    let mut fh = FailoverHarness::new(name, &[PRIMARY, BACKUP]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, route).await;
    let pace = fh.turn_points().router_pace().clone();
    let awake = w_b1.awake().expect("the primary replicates");

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_call_id(call_id_placed_on(PRIMARY, name))
        .through(proxy.addr())
        .send()
        .await;
    call.expect(100).await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    fh.advance(REPLICATE).await;
    let call_ref = w_b2.scan_one_backed_up(PRIMARY).await.expect("the call reached its backup");
    let hydrated = w_b2.metrics().repl_takeover_hydrated_total();

    let frozen = fh.now_ms();
    fh.mark(PRIMARY, None, "freeze", "the primary's running time stops");
    awake.hold();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    advance_to(&fh, frozen, T1).await;
    assert!(bob.repeat_unacked_finals().await, "the 2xx awaits its ACK");
    sip_clock::testkit::advance_settled(DISPATCHED_FOR).await;
    assert_eq!(answers_to(&fh, ALICE.parse().unwrap()), 0, "the dispatched 200 waits");
    fh.mark(PRIMARY, None, "freeze", "its router and both stream directions stop");
    pace.set(PRIMARY, Pace::Frozen);
    fh.stall(PRIMARY, BACKUP);
    fh.stall(BACKUP, PRIMARY);

    advance_to(&fh, frozen, 3 * T1).await;
    assert!(bob.repeat_unacked_finals().await, "the 2xx awaits its ACK");
    advance_to(&fh, frozen, READ_DEAD_AT).await;
    fh.mark("proxy", None, "verdict", "the proxy reads the frozen primary dead");
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    advance_to(&fh, frozen, 7 * T1).await;
    assert!(bob.repeat_unacked_finals().await, "the 2xx awaits its ACK");
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    assert!(w_b2.metrics().repl_takeover_hydrated_total() > hydrated, "the backup took over");
    advance_to(&fh, frozen, THAWS_AT).await;

    fh.heal(PRIMARY, BACKUP);
    fh.mark(PRIMARY, None, "thaw", "the primary runs again with two turns dispatched");
    awake.release();
    pace.set(PRIMARY, Pace::Free);
    proxy.set_health(PRIMARY, WorkerHealth::Alive);
    fh.advance(AFTER_THAW).await;

    assert_eq!(answers_to(&fh, ALICE.parse().unwrap()), 1, "the caller is answered once");
    assert_eq!(requests_to(&fh, bob.addr(), "BYE"), 0, "the call lives on");
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
}
