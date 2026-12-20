//! **A freeze shared by a primary and its backup**, as when their host
//! pauses: both stop running at one instant and thaw together. The backup
//! counts only the time it ran toward its silence bounds (ADR-0045 item 11),
//! so a stream the shared thaw finds silent is no sign of the primary's
//! death, and a verdict it was confirming then is refuted by the primary's
//! first frame after the thaw.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ primary ─INVITE─▶ bob, 180 back; replicated
//!   the backup's stream from the primary drops and the path is back; primary → backup stalls
//!   a proxy reads the live primary dead ─▶ backup: one connect at once, taken, no frame yet
//!   F       primary and backup frozen (5 s, past the idle and connect bounds)
//!   F+5 s   the backup thaws; 10 ms later the primary thaws and its stream flows
//!   the primary's frame refutes the verdict; bob's 200, ACK, BYE through the primary; one CDR
//! ```
//!
//! Timing axes: the verdict's connect is taken 200 ms before the freeze and
//! no frame of the primary reaches the backup until the thaw, so the one bound
//! armed before the freeze, the new stream's idle bound, would run out inside
//! it; the backup thaws first, the primary 10 ms after. The harness holds each
//! node's running time and its router: its other tasks keep being polled, so
//! what a bound reads is the running time alone.
//!
//! Beyond the failover sweep: no sweep fault freezes a host.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua_harness::Pace;
use failover_harness::{FailoverHarness, WorkerHealth};

use crate::departure_support::{bring_up_deciding, placed, CountedDecision};
use crate::inflight_resend::{settle_to_one_cdr, survivor_of, REPLICATE};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// How long the routing decision takes to answer.
const DECISION_DELAY: Duration = Duration::from_millis(300);
/// Long enough for both ends to read a cut stream ended, and shorter than the
/// pullers' first backoff (100 ms): the verdict meets the puller backing off.
const CUT_SEEN: Duration = Duration::from_millis(10);
/// From the verdict to the freeze: the verdict's connect is taken meanwhile.
const CONNECT_TAKEN: Duration = Duration::from_millis(200);
/// How long both nodes stay frozen: past the idle and connect bounds (2 s).
const FROZEN: Duration = Duration::from_secs(5);
/// How long after the backup the primary thaws.
const PRIMARY_THAWS_AFTER: Duration = Duration::from_millis(10);

#[tokio::test(start_paused = true)]
async fn a_verdict_confirmed_across_a_freeze_shared_with_the_primary_takes_nothing_over() {
    let name = "whole-process-freeze";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, _consults) = CountedDecision::counting(route, DECISION_DELAY);
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, decision).await;
    let pace = fh.turn_points().router_pace().clone();

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    let bak_ord = if pri_ord == "b1" { "b2" } else { "b1" };
    let mut at_bob = bob.receive("INVITE").await;
    at_bob.respond(180, "Ringing").await;
    call.expect(180).await;
    fh.advance(REPLICATE).await;
    let backup = survivor_of(&pri_ord, &w_b1, &w_b2);
    let primary = survivor_of(bak_ord, &w_b1, &w_b2);
    let hydrated = backup.metrics().repl_takeover_hydrated_total();

    fh.cut_streams(&pri_ord, bak_ord);
    fh.advance(CUT_SEEN).await;
    fh.heal(&pri_ord, bak_ord);
    fh.stall(&pri_ord, bak_ord);
    fh.mark("proxy", None, "misread", "a proxy reads the live primary dead");
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(CONNECT_TAKEN).await;

    let (pri_awake, bak_awake) = (primary.awake().unwrap(), backup.awake().unwrap());
    fh.mark(&pri_ord, Some(bak_ord), "freeze", "both processes stop at once");
    for (node, awake) in [(pri_ord.as_str(), &pri_awake), (bak_ord, &bak_awake)] {
        pace.set(node, Pace::Frozen);
        awake.hold();
    }
    fh.advance(FROZEN).await;
    fh.mark(bak_ord, None, "thaw", "the backup runs again");
    bak_awake.release();
    pace.set(bak_ord, Pace::Free);
    fh.advance(PRIMARY_THAWS_AFTER).await;
    fh.mark(&pri_ord, None, "thaw", "the primary runs again; its stream flows");
    pri_awake.release();
    pace.set(&pri_ord, Pace::Free);
    fh.resume(&pri_ord, bak_ord);
    fh.advance(Duration::from_millis(500)).await;

    assert_eq!(backup.metrics().dead_verdicts_taken_total(), 1, "the verdict is told");
    assert_eq!(
        backup.metrics().dead_verdicts_unconfirmed_total(),
        1,
        "the primary's frame after the thaw refutes it"
    );
    assert_eq!(backup.metrics().repl_takeover_hydrated_total(), hydrated, "nothing taken over");
    assert!(!backup.serves(&call_ref), "the ringing call stays with its primary");

    fh.mark("proxy", None, "flip", "the proxy reads the primary alive again");
    proxy.set_health(&pri_ord, WorkerHealth::Alive);
    fh.advance(Duration::from_millis(200)).await;
    at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    let backup = survivor_of(&pri_ord, &w_b1, &w_b2);
    assert_eq!(backup.metrics().repl_takeover_hydrated_total(), hydrated, "nothing taken over");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
