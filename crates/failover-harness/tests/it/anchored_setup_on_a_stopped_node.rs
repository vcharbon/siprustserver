//! **A node that stops between its relay allocation and its call's first
//! commit leaves the session to the call's backup.** The call's creation
//! write reached the backup owing the session by its name before the node
//! asked the relay. The backup ends the call without asking the relay
//! anything, and that end releases the session the stopped node allocated:
//! the call's caller CANCELs it, or its start bound has passed and the backup
//! refuses it unasked.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ primary ── creation write ─▶ backup
//!                            primary ── allocate(name) ─▶ relay   (never answered)
//!                            ✗ primary killed ✗
//!   alice CANCELs, or the backup refuses her 503: the backup asks the relay nothing
//!   the session the stopped node allocated is released
//! ```

use std::time::Duration;

use failover_harness::{assert_call_fully_released, WorkerHealth};

use crate::anchored_support::{anchored_on, SharedRelay};
use crate::departure_support::{kill_announced, placed};
use crate::inflight_resend::{
    bring_up, reboot_and_reclaim, settle_to_one_cdr, split_mut, survivor_of,
};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// The node dies with no departure told, the proxy reads it dead, and the
/// caller CANCELs: the backup takes the call over on the CANCEL, answers it
/// and ends the call, never asking the decision or the relay, and defers the
/// end to the node, which no verdict reads dead. The node restarts and
/// reclaims the ended call: the session is released once the call is over.
#[tokio::test(start_paused = true)]
async fn a_cancel_on_the_backup_releases_the_session_a_node_stopping_inside_its_allocation_left() {
    let name = "anchored-node-stops-inside-its-allocation";
    let (mut fh, relay) = anchored_on(name, SharedRelay::hanging_first());
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (mut proxy, mut w_b1, mut w_b2) = bring_up(&mut fh).await;
    proxy.tell_no_dead_verdict();

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    fh.advance(Duration::from_millis(50)).await;
    assert_eq!(relay.held().len(), 1, "the primary's consult allocated, unanswered");

    let (primary, _) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    fh.mark(&pri_ord, None, "crash", "node down inside its allocation, departure unannounced");
    primary.crash();
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(300)).await;
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    call.expect(487).await;
    fh.advance(Duration::from_secs(5)).await;
    assert_eq!(relay.asked().len(), 1, "the backup asks the relay nothing");

    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    assert_eq!(relay.asked().len(), 1, "no node asks the relay again");
    assert_eq!(relay.held(), Vec::<String>::new(), "the cancelled call's end released the session");
    assert_call_fully_released(&[survivor_of(&pri_ord, &w_b1, &w_b2)], &call_ref).await;
    drop(proxy);
}

/// The start bound of a new call.
const START_BOUND_MS: i64 = b2bua::config::B2buaConfig::DEFAULT_CALL_START_BOUND_MS;

/// The node stops past the call's start bound, inside its setup budget: the
/// backup refuses the caller 503 asking nothing, the relay included, and the
/// session the stopped node allocated is released by the name its creation
/// write owes.
#[tokio::test(start_paused = true)]
async fn a_backup_refusing_the_call_unasked_releases_the_session_its_creation_write_owes() {
    let name = "anchored-node-stops-past-the-start-bound";
    let (mut fh, relay) = anchored_on(name, SharedRelay::hanging_first());
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up(&mut fh).await;

    let received = fh.now_ms();
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    fh.advance(Duration::from_millis(50)).await;
    assert_eq!(relay.held().len(), 1, "the primary's consult allocated, unanswered");
    let past_the_bound = received + START_BOUND_MS + 300 - fh.now_ms();
    fh.advance(Duration::from_millis(past_the_bound.unsigned_abs())).await;

    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    kill_announced(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    call.expect(503).await;
    let survivor = survivor_of(&pri_ord, &w_b1, &w_b2);
    let released = fh
        .settle_terminal(async || {
            survivor.memory_clean() && !survivor.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(released, "nothing of the call is left live or stored");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(relay.asked().len(), 1, "the backup asks the relay nothing");
    assert_eq!(relay.held(), Vec::<String>::new(), "the refused call's end released the session");
    assert_call_fully_released(&[survivor], &call_ref).await;
    drop(proxy);
}
