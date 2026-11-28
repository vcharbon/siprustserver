//! **An anchored call ended on the copy of a primary read dead releases its
//! relay session with no turn of the primary.** The copy that ends the call
//! defers its end to the primary (ADR-0020 X3): that end runs nothing but
//! what leaves with the wire. Once a dead verdict on the primary is
//! confirmed on the replication link, the session is released by its name as
//! the call's limiter key is, by the copy's end when it comes after the
//! verdict, by the verdict's sweep when it came before. A verdict the stream
//! has not confirmed releases nothing: a wrong release cuts live media.
//!
//! ```text
//!   P crashes, or is cut off · the proxy reads it dead
//!   alice ──BYE──▶ proxy ──▶ B   (ends the call, defers it to P)
//!   the session leaves at the end, or at the confirmed verdict when it comes later
//!   P departs: the one CDR, nothing more released
//! ```

use std::time::Duration;

use failover_harness::{assert_call_fully_released, ReplicatedB2buaSut, WorkerHealth};
use scenario_harness::{Agent, Dialog};

use crate::anchored_support::{anchored, SharedRelay};
use crate::departure_support::placed;
use crate::inflight_resend::bring_up;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// Longer than the replication idle bound (`B2BUA_REPL_IDLE_TIMEOUT_MS`): a
/// verdict on a silent primary is confirmed within it.
const CONFIRMED_WITHIN: Duration = Duration::from_secs(3);

/// An established anchored call between alice and bob, replicated to its
/// backup.
struct Placed {
    fh: failover_harness::FailoverHarness,
    relay: std::sync::Arc<SharedRelay>,
    alice: Agent,
    bob: Agent,
    proxy: failover_harness::ProxySut,
    w_b1: ReplicatedB2buaSut,
    w_b2: ReplicatedB2buaSut,
    pri_ord: String,
    call_ref: String,
    dialog: Dialog,
}

async fn place(name: &str) -> Placed {
    let (mut fh, relay) = anchored(name);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, w_b1, w_b2) = bring_up(&mut fh).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    bob.receive("ACK").await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    assert_eq!(relay.held().len(), 1, "the call holds its session");
    Placed { fh, relay, alice, bob, proxy, w_b1, w_b2, pri_ord, call_ref, dialog }
}

/// The primary crashes and the proxy reads it dead; the verdict is confirmed
/// while the call is quiet. The caller's BYE then ends the call on the
/// backup, which defers its end and releases the session at once. The
/// primary departs: the sweep discharges the ended call.
#[tokio::test(start_paused = true)]
async fn an_end_on_the_copy_of_a_confirmed_dead_primary_releases_the_session() {
    let Placed {
        mut fh,
        relay,
        alice,
        bob,
        proxy,
        mut w_b1,
        mut w_b2,
        pri_ord,
        call_ref,
        mut dialog,
    } = place("anchored-end-on-a-dead-primarys-copy").await;
    let (primary, backup) = if pri_ord == "b1" { (&mut w_b1, &w_b2) } else { (&mut w_b2, &w_b1) };
    primary.crash();
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(CONFIRMED_WITHIN).await;
    assert_eq!(backup.metrics().dead_verdicts_taken_total(), 1, "the verdict is told");
    assert_eq!(backup.metrics().dead_verdicts_unconfirmed_total(), 0, "and confirmed");
    assert_eq!(relay.held().len(), 1, "the quiet call keeps its session");

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_millis(500)).await;
    assert!(backup.holds_any_trace(&call_ref).await, "the ended call waits for its primary");
    assert_eq!(relay.held(), Vec::<String>::new(), "the copy's end released the session");

    fh.depart(&pri_ord);
    let discharged = fh.settle_terminal(async || !backup.holds_any_trace(&call_ref).await).await;
    assert!(discharged, "the departure's sweep discharged the deferred end");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(relay.held(), Vec::<String>::new());
    assert_call_fully_released(&[backup], &call_ref).await;
    drop(proxy);
}

/// The primary is cut off with its replication stream connected and silent,
/// and the proxy reads it dead; the caller's BYE reaches the backup before
/// the stream confirms the verdict at its idle bound. The copy ends the call
/// and defers it, its session kept; the confirmed verdict releases it. The
/// primary departs: the sweep discharges the ended call.
#[tokio::test(start_paused = true)]
async fn an_end_deferred_before_the_verdict_releases_the_session_at_the_confirmed_verdict() {
    let Placed {
        mut fh,
        relay,
        alice,
        bob,
        proxy,
        mut w_b1,
        mut w_b2,
        pri_ord,
        call_ref,
        mut dialog,
    } = place("anchored-end-before-the-verdict").await;
    let bak_ord = if pri_ord == "b1" { "b2" } else { "b1" };
    let (primary, backup) = if pri_ord == "b1" { (&mut w_b1, &w_b2) } else { (&mut w_b2, &w_b1) };
    fh.partition(&pri_ord, bak_ord);
    fh.cut_signalling(&pri_ord, primary.sip_addr());
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(300)).await;
    assert_eq!(backup.metrics().dead_verdicts_taken_total(), 1, "the verdict is told");

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_millis(100)).await;
    assert_eq!(
        relay.held().len(),
        1,
        "the end defers the release: the verdict waits on the stream"
    );

    fh.advance(CONFIRMED_WITHIN).await;
    assert_eq!(backup.metrics().dead_verdicts_unconfirmed_total(), 0, "the stream confirmed it");
    assert!(backup.holds_any_trace(&call_ref).await, "the ended call waits for its primary");
    assert_eq!(relay.held(), Vec::<String>::new(), "the confirmed verdict released the session");

    fh.mark(&pri_ord, None, "crash", "the cut-off host's process ends");
    primary.crash();
    fh.depart(&pri_ord);
    let discharged = fh.settle_terminal(async || !backup.holds_any_trace(&call_ref).await).await;
    assert!(discharged, "the departure's sweep discharged the deferred end");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(relay.held(), Vec::<String>::new());
    assert_call_fully_released(&[backup], &call_ref).await;
    drop(proxy);
}
