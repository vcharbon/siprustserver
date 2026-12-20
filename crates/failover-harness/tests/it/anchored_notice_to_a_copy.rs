//! **A relay's notice of a session gone delivered to a node holding only a
//! copy of the call is dropped there; the call lives on at its owner.** No
//! incident: a healthy cluster, the call served by its primary P, its backup
//! B holding the replica, both workers sharing one relay. B's host delivers
//! the notice of the call's session to B's own inbox, as a notice addressed
//! to B before a handback would reach it. B finds no call of the session
//! resident: it counts `no_call`, sends nothing and takes nothing over. The
//! session stays held; the call goes on at P and ends with its own BYE,
//! which releases it.
//!
//! ```text
//!   alice ──INVITE──▶ proxy ──▶ P ──▶ bob   (P serves, B holds the replica)
//!   B ◀── session gone (a notice)            B: no_call, nothing sent
//!   bob ──BYE──▶ P ──▶ alice                 the call ends at P
//! ```

use std::time::Duration;

use b2bua::anchor::{GoneOutcome, GoneSource};
use failover_harness::assert_call_fully_released;

use crate::anchored_relay_support::{forwarding, ANSWER, OFFER};
use crate::departure_support::placed;
use crate::inflight_resend::bring_up;

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

#[tokio::test(start_paused = true)]
async fn a_notice_to_a_node_holding_a_copy_is_dropped_and_the_call_lives_on_at_its_owner() {
    let (mut fh, relay) = forwarding("anchored-notice-to-a-copy");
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

    let mark = fh.sip_entries().len();
    assert_eq!(relay.notices_to(backup.sip_addr()).gone(session), Ok(()));
    fh.advance(Duration::from_millis(200)).await;
    let sent = fh.sip_entries().into_iter().skip(mark).filter(|e| e.from == backup.sip_addr());
    assert_eq!(sent.count(), 0, "the copy sends nothing");
    assert!(!backup.serves(&call_ref), "and takes nothing over");
    assert!(primary.serves(&call_ref), "the call lives on at its owner");
    let gone = backup.relay_counts().expect("the worker is given the relay").sessions_gone;
    assert_eq!(gone.get(GoneSource::Notice, GoneOutcome::NoCall), 1, "{gone:?}");
    assert_eq!(gone.rows().map(|(_, _, n)| n).sum::<u64>(), 1, "{gone:?}");
    assert_eq!(relay.sessions().await, 1, "the session is not released");

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_millis(500)).await;
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(relay.sessions().await, 0, "the call's end releases its session");
    assert_call_fully_released(&[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    relay.close().await;
    drop(proxy);
}
