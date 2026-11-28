//! **A node whose endpoint left the slice while its call's decision was in
//! flight leaves the relay session to the backup that took the call over.**
//! The call's creation write reached the backup owing the session by its
//! name. The node is withdrawn and cut off the SIP plane, and stays alive and
//! on the relay's; the backup's departure sweep asks the decision again,
//! allocates the session and connects the call. The node's own decision then
//! returns a route: the node asks the relay nothing and refuses the caller
//! (ADR-0047) owing no session, so the session stays held for the call the
//! backup serves, and the backup's end releases it.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ b1 ── creation write ─▶ b2     (b1's decision slow)
//!   b1 withdrawn, cut off the SIP plane, alive
//!   b2 asks again, allocate(name), bob answers, alice ACKs
//!   b1's decision returns a route: no allocation, and its 503 owes no session
//!   bob hangs up on b2: the session is released
//! ```

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::{CallDecisionEngine, ScriptedDecisionEngine};
use b2bua::limiter::NoopLimiter;
use failover_harness::assert_call_fully_released;

use crate::anchored_support::anchored;
use crate::departure_support::{
    call_id_placed_on, placed, spawn_front_proxy, CountedDecision, B1, B2,
};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// How long the first owner's decision takes: inside its setup budget, past
/// the backup's re-ask and the callee's answer.
const SLOW: Duration = Duration::from_millis(2_500);
/// How long the backup's decision takes.
const FAST: Duration = Duration::from_millis(100);

/// A routing decision to bob answering after `delay`, and its consult count.
fn routing_after(
    delay: Duration,
) -> (Arc<dyn CallDecisionEngine>, Arc<std::sync::atomic::AtomicUsize>) {
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    CountedDecision::counting(route, delay)
}

#[tokio::test(start_paused = true)]
async fn a_node_out_of_the_slice_leaves_the_session_to_the_backup_that_routed_the_call() {
    let name = "anchored-decision-after-leaving-the-slice";
    let (mut fh, relay) = anchored(name);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let proxy = spawn_front_proxy(&fh).await;
    let (slow, _) = routing_after(SLOW);
    let (fast, reasked) = routing_after(FAST);
    let (callee, outbound) = (("127.0.0.1", 5070), ("127.0.0.1", 5080));
    let noop = || Arc::new(NoopLimiter);
    let b1 = fh.spawn_worker_limited("b1", "b1", B1, &["b2"], callee, outbound, slow, noop()).await;
    let b2 = fh.spawn_worker_limited("b2", "b2", B2, &["b1"], callee, outbound, fast, noop()).await;
    fh.advance(Duration::from_millis(500)).await;
    assert!(b1.is_ready() && b2.is_ready(), "both workers ready at steady state");

    let call_id = call_id_placed_on("b1", "left-the-slice");
    let sent_at = fh.now_ms();
    let invite = alice.invite(&bob).identity(&call_id, "left-the-slice-from-tag");
    let mut call = invite.with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &b1, &b2).await;
    assert_eq!(pri_ord, "b1", "the call is placed on b1");

    fh.withdraw("b1");
    fh.cut_signalling("b1", b1.sip_addr());
    let mut uas = bob.receive("INVITE").await;
    assert_eq!(reasked.load(Ordering::SeqCst), 1, "the backup asked the decision again");
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let held = relay.held();
    assert_eq!(held.len(), 1, "the call the backup serves holds its session");

    let returned_at = sent_at + i64::try_from(SLOW.as_millis()).unwrap() + 500;
    fh.advance(Duration::from_millis((returned_at - fh.now_ms()).unsigned_abs())).await;
    assert_eq!(relay.held(), held, "the session stays held for the call the backup serves");
    assert_eq!(
        relay.released(),
        Vec::<String>::new(),
        "the node out of the slice releases nothing"
    );
    assert_eq!(relay.asked().len(), 1, "the node out of the slice asks the relay nothing");

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    let released = fh
        .settle_terminal(async || b2.memory_clean() && !b2.holds_any_trace(&call_ref).await)
        .await;
    assert!(released, "nothing of the call is left live or stored on the backup");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(relay.held(), Vec::<String>::new(), "the backup's end released the session");
    assert_call_fully_released(&[&b2], &call_ref).await;
    drop((b1, proxy));
}
