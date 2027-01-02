//! **A relay's notice that a session is silent, delivered to a node holding
//! only a copy of the call, releases nothing; the call lives on at its
//! owner.** No incident: a healthy cluster, the call served by its primary P,
//! its backup B holding the replica, both workers sharing one relay. B's host
//! delivers the notice to B's own inbox, as a notice addressed to B before a
//! handback would reach it. B serves no call of the session, and its copy
//! tells it that one lives: the session stays held, and the call ends with
//! its own BYE, which releases it.
//!
//! ```text
//!   alice ──INVITE──▶ proxy ──▶ P ──▶ bob   (P serves, B holds the replica)
//!   B ◀── session silent (a notice)          B: nothing released
//!   bob ──BYE──▶ P ──▶ alice                 the call ends at P
//! ```

use std::time::Duration;

use failover_harness::assert_call_fully_released;

use crate::anchored_relay_support::{forwarding, ANSWER, OFFER};
use crate::departure_support::placed;
use crate::inflight_resend::bring_up;

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

#[tokio::test(start_paused = true)]
async fn a_silence_told_to_a_node_holding_a_copy_releases_nothing() {
    let (mut fh, relay) = forwarding("anchored-silence-to-a-copy");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, w_b1, w_b2) = bring_up(&mut fh).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    let (primary, backup) = if pri_ord == "b1" { (&w_b1, &w_b2) } else { (&w_b2, &w_b1) };
    fh.advance(Duration::from_millis(200)).await;
    let [session] = relay.allocated().try_into().expect("the call holds one session");

    for worker in [backup, primary] {
        assert_eq!(relay.notices_to(worker.sip_addr()).silent(session.clone()), Ok(()));
        fh.advance(Duration::from_millis(200)).await;
        assert_eq!(relay.sessions().await, 1, "the session is not released");
    }
    assert!(!backup.serves(&call_ref), "the copy takes nothing over");
    assert!(primary.serves(&call_ref), "the call lives on at its owner");

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_millis(500)).await;
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(relay.sessions().await, 0, "the call's end releases its session");
    assert_call_fully_released(&[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    relay.close().await;
    drop(proxy);
}
