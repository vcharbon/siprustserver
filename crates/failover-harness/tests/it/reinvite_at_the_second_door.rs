//! **A re-INVITE at the second address of a realm, pending as its worker is lost.** The call
//! was set up at the first address. The worker that takes over holds the re-INVITE where it
//! came in: its copy, its CANCEL and its answer are of that address (RFC 3261 §9.1, §18.2.2).
//!
//! ```text
//!   alice ───── first address ──╗
//!   alice ══ re-INVITE ═ second ╩ proxy ══link══ b1, then b2 ══link══ proxy ── bob
//! ```

use std::time::Duration;

use failover_harness::cluster::{Cluster, OTHER_OUTSIDE, OUTSIDE};
use failover_harness::sweep::BOB;
use failover_harness::worker_ordinals;
use scenario_harness::{Agent, ClientReinvite, Dialog, ServerTxn};
use sip_message::Transport;

use crate::call_over_connections::{at, ends_clean, OVER};
use crate::call_over_two_doors::{to_bob, ON_PURPOSE};
use crate::call_terminate_on_backup::{ANSWER, OFFER};

struct Pending {
    cluster: Cluster,
    alice: Agent,
    bob: Agent,
    hers: Dialog,
    again: ClientReinvite,
    at_bob: ServerTxn,
    call_ref: String,
}

/// Alice's re-INVITE at the second address reached bob, who sent a 100 alone, and a second
/// later the worker of the call is lost where `is_lost`.
async fn pending(transport: Transport, name: &str, alices: &str, is_lost: bool) -> Pending {
    let mut cluster = Cluster::start_over(transport, name, &to_bob(), &[alices]).await;
    cluster.fh.allow_rfc_violation("mid-dialog-wire-destination", ON_PURPOSE);
    let alice = cluster.fh.agent("alice", alices).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (primary, backup) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut hers = call.ack().await;
    bob.receive("ACK").await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    cluster.fh.advance(Duration::from_millis(200)).await;

    hers.goes_by(at(OTHER_OUTSIDE));
    let again = hers.reinvite(Some(OFFER)).await;
    let mut at_bob = bob.receive("INVITE").await;
    at_bob.respond(100, "Trying").await;
    cluster.fh.advance(Duration::from_secs(1)).await;
    if is_lost {
        cluster.kill(&primary, &backup);
    }
    cluster.fh.advance(Duration::from_secs(1)).await;
    Pending { cluster, alice, bob, hers, again, at_bob, call_ref }
}

async fn she_hangs_up(name: &str, pending: Pending) {
    let Pending { cluster, alice, bob, mut hers, call_ref, .. } = pending;
    let mut bye = hers.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

#[tokio::test(start_paused = true)]
async fn it_is_cancelled_where_it_was_sent() {
    for (transport, [alices, _], named) in OVER {
        for is_lost in [false, true] {
            let name = format!("reinvite-over-{named}-second-door-cancelled-{is_lost}");
            let mut pending = pending(transport, &name, alices, is_lost).await;
            let mut cancelled = pending.again.cancel().await;
            cancelled.expect(200).await;
            pending.bob.receive("CANCEL").await.respond(200, "OK").await;
            pending.at_bob.respond(487, "Request Terminated").await;
            pending.again.expect(487).await;
            she_hangs_up(&name, pending).await;
        }
    }
}

/// Alice withholds her ACK for a while: each copy of the 200 is the message it repeats, on the
/// connection she sent the re-INVITE on.
#[tokio::test(start_paused = true)]
async fn its_answer_and_the_copies_of_it_leave_by_where_it_was_sent() {
    for (transport, [alices, _], named) in OVER {
        for is_lost in [false, true] {
            let name = format!("reinvite-over-{named}-second-door-answered-{is_lost}");
            let mut pending = pending(transport, &name, alices, is_lost).await;
            let before = pending.cluster.fh.sip_entries().len();
            pending.at_bob.respond(200, "OK").with_sdp(ANSWER).await;
            pending.again.expect(200).await;
            pending.cluster.fh.advance(Duration::from_millis(1_700)).await;
            let entries = pending.cluster.fh.sip_entries().split_off(before);
            let of_hers =
                entries.iter().filter(|e| e.to == at(alices) && e.raw.starts_with(b"SIP/2.0 200"));
            let from: Vec<_> = of_hers.map(|entry| entry.from).collect();
            assert!(from.len() >= 2, "{name}: {from:?}");
            assert!(from.iter().all(|from| *from == at(OTHER_OUTSIDE)), "{name}: {from:?}");
            while pending.bob.take_queued().await.is_some() {}
            pending.hers.ack(None).await;
            pending.bob.receive("ACK").await;
            she_hangs_up(&name, pending).await;
        }
    }
}
