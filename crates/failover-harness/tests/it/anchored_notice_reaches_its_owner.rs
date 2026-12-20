//! **The relay's notice of a session gone reaches the worker that serves the
//! call, and the call ends there.** No incident: a healthy cluster, the call
//! served by its primary P, its backup B holding the replica, both workers
//! sharing one relay. The relay lets the call's session go on its own; its
//! notice carries the notice address P stated with the call's far addresses,
//! so it reaches P alone. P ends the call with a BYE to each party; B counts
//! nothing and sends nothing.
//!
//! ```text
//!   alice ──INVITE──▶ proxy ──▶ P ──▶ bob   (P serves, B holds the replica)
//!   relay ── session gone ──▶ P             addressed to P, not to B
//!   P ──BYE──▶ bob, P ──BYE──▶ alice        the call ends at P
//! ```

use std::time::Duration;

use b2bua::anchor::{GoneOutcome, GoneSource};
use failover_harness::{assert_call_fully_released, ReplicatedB2buaSut};

use crate::anchored_relay_support::{forwarding, ANSWER, OFFER};
use crate::departure_support::placed;
use crate::inflight_resend::bring_up;

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

#[tokio::test(start_paused = true)]
async fn the_notice_of_a_session_gone_reaches_the_worker_serving_the_call_alone() {
    let (mut fh, relay) = forwarding("anchored-notice-reaches-its-owner");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, w_b1, w_b2) = bring_up(&mut fh).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    let (primary, backup) = if pri_ord == "b1" { (&w_b1, &w_b2) } else { (&w_b2, &w_b1) };
    fh.advance(Duration::from_millis(200)).await;

    let mark = fh.sip_entries().len();
    relay.expire().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    alice.receive("BYE").await.respond(200, "OK").await;
    fh.advance(Duration::from_millis(200)).await;

    let sent = fh.sip_entries().into_iter().skip(mark).filter(|e| e.from == backup.sip_addr());
    assert_eq!(sent.count(), 0, "the backup sends nothing");
    assert_counted(primary, &[(GoneSource::Notice, GoneOutcome::Ended)]);
    assert_counted(backup, &[]);
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_eq!(relay.sessions().await, 0, "the relay holds nothing");
    assert_call_fully_released(&[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    relay.close().await;
    drop(proxy);
}

/// `worker` counted one session gone for each of `rows`, learnt from its
/// source and come to its outcome; no other.
fn assert_counted(worker: &ReplicatedB2buaSut, rows: &[(GoneSource, GoneOutcome)]) {
    let counts = worker.relay_counts().expect("the worker is given the relay");
    for (source, counted, n) in counts.sessions_gone.rows() {
        let expected = rows.iter().filter(|row| **row == (source, counted)).count() as u64;
        assert_eq!(n, expected, "{} {}: {counts:?}", source.label(), counted.label());
    }
}
