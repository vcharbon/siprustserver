//! A callee's INVITE is CANCELled, and a proxy that forked it keeps relaying
//! provisionals of new branches (RFC 3261 §16.7): each unreliable one under a
//! new To-tag is absorbed, the record neither written nor replicated for it,
//! so a callee makes no replication traffic on a call going away.

use std::time::Duration;

use failover_harness::ReplicatedB2buaSut;

use crate::event_ahead_of_the_meeting::{ends, passes, RING};
use crate::ringing_call_taken_over_on_departure::{place_ringing_for, Callee, Placed};

/// Longer than a message and what it draws take, shorter than a first
/// retransmission.
const AT_ONCE: Duration = Duration::from_millis(400);

/// The version of the record `node` serves live, which each write of it moves.
fn versions(p: &Placed, node: &ReplicatedB2buaSut) -> (i64, i64) {
    node.live_topology(&p.ringing_ref).expect("the call is going away").vector()
}

#[tokio::test(start_paused = true)]
async fn a_new_ring_behind_the_cancel_writes_no_record() {
    let mut p = place_ringing_for("ring-behind-cancel", Callee::Ringing, RING).await;
    p.ringing.cancel().await.expect(200).await;
    p.ringing.expect(487).await;
    p.bob.receive_tolerating("CANCEL", &["OPTIONS"]).await.respond(200, "OK").await;
    passes(AT_ONCE).await;
    let written = versions(&p, &p.w_b1);
    for n in 0..10 {
        p.at_bob.respond(180, "Ringing").with_to_tag(&format!("fork-{n}")).await;
    }
    passes(AT_ONCE).await;
    assert_eq!(versions(&p, &p.w_b1), written, "ten rings, no write");
    p.at_bob.respond(487, "Request Terminated").await;
    p.bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    ends(p, Vec::new()).await;
}
