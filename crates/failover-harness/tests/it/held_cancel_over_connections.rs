//! **A CANCEL held for a silent callee over TCP or TLS when the worker is lost.** The other
//! worker rebuilds the INVITE's transaction with its callee's peer, which the callee's 100
//! then matches (RFC 3261 §9.1, ADR-0058).
//!
//! ```text
//!   alice ── CANCEL ── proxy ══link══ b1, which holds it ✗
//!                      proxy ══link══ b2 ── CANCEL ── proxy ── bob
//! ```
//!
//! Beyond the failover sweep: a callee that has sent nothing before the loss.

use std::time::Duration;

use failover_harness::cluster::{Cluster, OUTSIDE};

use crate::call_over_connections::{at, ends_clean, to, OVER};
use crate::call_terminate_on_backup::OFFER;

/// Bob had sent nothing, so the lost worker held its CANCEL for him (§9.1): the other one
/// sends it on his 100.
#[tokio::test(start_paused = true)]
async fn a_cancel_held_at_the_loss_is_sent_on_the_callees_100() {
    for (transport, [alices, bobs], named) in OVER {
        let name = format!("cancel-over-{named}-held-at-the-loss");
        let recipe = to(bobs, named);
        let mut cluster = Cluster::start_over(transport, &name, &recipe, &[alices, bobs]).await;
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", bobs).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        call.expect(100).await;
        let mut uas = bob.receive("INVITE").await;
        let (primary, backup) = failover_harness::worker_ordinals(uas.request());
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        call.cancel().await.expect(200).await;
        call.expect(487).await;
        cluster.fh.advance(Duration::from_millis(500)).await;
        cluster.kill(&primary, &backup);
        cluster.fh.advance(Duration::from_secs(1)).await;

        uas.respond(100, "Trying").await;
        bob.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
        uas.respond(487, "Request Terminated").await;
        bob.receive_absorbing("ACK", &["INVITE"]).await;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}
