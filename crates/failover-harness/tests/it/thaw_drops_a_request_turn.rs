//! **A request whose turn lands nothing at the thaw is served on its next
//! copy.** The caller's in-dialog INFO reaches the primary in the instant
//! before it freezes: dispatched to the call's queue, its turn waits for the
//! node to run again. The proxy reads the primary dead, and the callee's own
//! INFO takes the call over on the backup, which relays it to the caller. At
//! the thaw the caller's INFO turn lands nothing over the backup's write; its
//! server transaction is left unanswered and relinquished, so the caller's
//! next Timer E copy (RFC 3261 §17.1.2.2) reaches the router, and the call,
//! met with the backup's write, relays it to the callee and its 200 back.
//!
//! ```text
//!   alice ─INVITE─▶ b1 ─INVITE─▶ bob, 200, ACK; replicated to b2
//!   F         b1's running time stops; alice's INFO reaches b1's router,
//!             dispatched to the call's queue; then b1's router stops and
//!             its streams are cut
//!   F+0.5 s, F+1.5 s, F+3.5 s   alice's INFO copies, absorbed by b1's
//!             transaction
//!   F+3.9 s   the proxy reads b1 dead; bob ─INFO─▶ proxy ─▶ b2: confirmed
//!             on the cut stream, taken over, relayed ─▶ alice, 200 ─▶ bob
//!   F+7 s     b1 thaws with the streams back; its INFO turn lands nothing
//!   F+7.5 s   alice's INFO copy ─▶ b1 ─INFO─▶ bob, 200 ─▶ alice
//!   the call lives to the caller's BYE, one CDR
//! ```
//!
//! Timing axes, from the freeze F: the running time stops first and the
//! router 20 ms after the caller's INFO, once it dispatched it: the harness's
//! way to stop a worker between a dispatch and its run. The proxy reads the
//! primary dead from F+3.9 s to the thaw at F+7 s, between two Timer E copies,
//! so every copy reaches the primary. The heal comes with the thaw; the copy
//! at F+7.5 s finds the call met or is held behind the meeting, either way
//! served on the met call.
//!
//! Beyond the failover sweep: no sweep fault freezes a worker alone.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua_harness::Pace;
use failover_harness::{FailoverHarness, WorkerHealth};
use sip_message::generators::InDialogMethod;
use sip_message::Method;

use crate::departure_support::{bring_up_deciding, call_id_placed_on};
use crate::inflight_resend::{last_request_sent, settle_to_one_cdr, REPLICATE};
use crate::thaw_after_a_takeover::{advance_to, requests_to, ANSWER, OFFER, T1};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const PRIMARY: &str = "b1";
const BACKUP: &str = "b2";
/// From the caller's INFO to the router's stop: the router dispatches it
/// meanwhile.
const DISPATCHED_FOR: Duration = Duration::from_millis(20);
/// RFC 3261 T2: Timer E's interval stops doubling here.
const T2: Duration = Duration::from_millis(4_000);
/// When the proxy reads the frozen primary dead, after the freeze: past the
/// caller's third copy.
const READ_DEAD_AT: Duration = Duration::from_millis(3_900);
/// When the primary thaws, after the freeze: before the caller's fourth copy.
const THAWS_AT: Duration = Duration::from_millis(7_000);

/// The caller's Timer E copies, after its first send at the freeze: T1,
/// doubling to T2 (§17.1.2.2).
fn timer_e_copies() -> Vec<Duration> {
    let (mut at, mut gap, mut copies) = (Duration::ZERO, T1, Vec::new());
    for _ in 0..4 {
        at += gap;
        copies.push(at);
        gap = (gap * 2).min(T2);
    }
    copies
}

#[tokio::test(start_paused = true)]
async fn the_callers_request_dropped_at_the_thaw_is_served_on_its_next_copy() {
    let name = "thaw-drops-a-request-turn";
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
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut callee = uas.dialog();
    fh.advance(REPLICATE).await;
    let call_ref = w_b2.scan_one_backed_up(PRIMARY).await.expect("the call reached its backup");

    let frozen = fh.now_ms();
    fh.mark(PRIMARY, None, "freeze", "the primary's running time stops");
    awake.hold();
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    sip_clock::testkit::advance_settled(DISPATCHED_FOR).await;
    fh.mark(PRIMARY, None, "freeze", "its router stops and its streams are cut");
    pace.set(PRIMARY, Pace::Frozen);
    fh.partition(PRIMARY, BACKUP);
    let (copy, to) = last_request_sent(&fh, alice.addr(), &Method::Info);
    let copies = timer_e_copies();

    for at in &copies[..3] {
        advance_to(&fh, frozen, *at).await;
        alice.try_send_datagram(&copy, to).await.expect("the caller's INFO goes again");
    }
    advance_to(&fh, frozen, READ_DEAD_AT).await;
    fh.mark("proxy", None, "verdict", "the proxy reads the frozen primary dead");
    proxy.set_health(PRIMARY, WorkerHealth::Dead);
    let mut callee_info = callee.request(InDialogMethod::Info, None).await;
    alice.receive("INFO").await.respond(200, "OK").await;
    callee_info.expect(200).await;
    assert!(w_b2.serves(&call_ref), "the backup took the call over");
    assert_eq!(requests_to(&fh, bob.addr(), "INFO"), 0, "the caller's INFO waits");
    advance_to(&fh, frozen, THAWS_AT).await;

    fh.heal(PRIMARY, BACKUP);
    fh.mark(PRIMARY, None, "thaw", "the primary runs again with the caller's INFO dispatched");
    awake.release();
    pace.set(PRIMARY, Pace::Free);
    proxy.set_health(PRIMARY, WorkerHealth::Alive);
    advance_to(&fh, frozen, copies[3]).await;
    alice.try_send_datagram(&copy, to).await.expect("the caller's INFO goes again");
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    fh.advance(Duration::from_millis(500)).await;

    assert_eq!(requests_to(&fh, bob.addr(), "INFO"), 1, "the callee is sent the INFO once");
    assert_eq!(requests_to(&fh, bob.addr(), "BYE"), 0, "the call lives on");
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
}
