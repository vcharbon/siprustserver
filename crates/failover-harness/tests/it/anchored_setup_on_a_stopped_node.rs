//! **A node that stops between its relay allocation and its call's first
//! commit leaves the session to the call's backup.** The call's creation
//! write reached the backup owing the session by its name before the node
//! asked the relay; the backup takes the undecided call over, asks the
//! decision again, allocates under the same name, and the call's end
//! releases the one session both allocations name.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ primary ── creation write ─▶ backup
//!                            primary ── allocate(name) ─▶ relay   (never answered)
//!                            ✗ primary killed ✗
//!   backup asks again, allocate(name) ─▶ relay, bob dialled, answers, hangs up
//!   the session the stopped node allocated is released
//! ```

use std::time::Duration;

use failover_harness::assert_call_fully_released;

use crate::anchored_support::{anchored_on, SharedRelay};
use crate::departure_support::{kill_announced, placed};
use crate::inflight_resend::{bring_up, split_mut, survivor_of};
use crate::undecided_call_settled_on_departure::answer_and_hang_up;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

#[tokio::test(start_paused = true)]
async fn a_node_stopping_inside_its_allocation_leaves_the_session_to_the_backup() {
    let name = "anchored-node-stops-inside-its-allocation";
    let (mut fh, relay) = anchored_on(name, SharedRelay::hanging_first());
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up(&mut fh).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    fh.advance(Duration::from_millis(50)).await;
    assert_eq!(relay.held().len(), 1, "the primary's consult allocated, unanswered");

    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    kill_announced(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    answer_and_hang_up(&mut call, &bob).await;
    let survivor = survivor_of(&pri_ord, &w_b1, &w_b2);
    let released = fh
        .settle_terminal(async || {
            survivor.memory_clean() && !survivor.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(released, "nothing of the call is left live or stored");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    let asked = relay.asked();
    assert_eq!(asked.len(), 2, "the backup's consult allocated again");
    assert_eq!(asked[0], asked[1], "under the name the stopped node allocated");
    assert_eq!(relay.held(), Vec::<String>::new(), "the call's end released the session");
    assert_call_fully_released(&[survivor], &call_ref).await;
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
