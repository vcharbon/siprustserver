//! **A re-INVITE refused as its primary died draws that refusal from the
//! backup.** The callee refuses the caller's re-INVITE; the backup applies the
//! turn that relays the 488 and the primary dies before the 488 leaves. The
//! caller heard nothing of her INVITE, its 100 lost, so she repeats it on
//! Timer A (RFC 3261 §17.1.1.2), sent here by hand as the backup takes the
//! call over. The record holds the INVITE refused, so the backup answers the
//! repeat with that 488 (§17.2.1), asks the callee nothing, and relays her ACK
//! to no one, which ends the 488's Timer G. The callee's own 488, repeated on his Timer G, is
//! ACKed there too. The call goes on to her BYE.
//!
//! ```text
//!   alice ─re-INVITE─▶ b1 ─re-INVITE─▶ bob ─488─▶ b1; the write applied at b2
//!                      ✗ b1 killed before its 488 leaves ✗
//!   alice ─re-INVITE (Timer A)─▶ b2 ─488─▶ alice ─ACK─▶ b2; bob is asked once
//! ```
//!
//! Beyond the failover sweep: the refusal is on the record and never on the
//! wire.

use std::time::Duration;

use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, FailoverHarness, TurnAt, TurnPoint};
use sip_message::Method;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::inflight_resend::last_request_sent;
use crate::thaw_after_a_takeover::{requests_to, T1};

/// Past several rungs of Timer G (RFC 3261 §17.2.1), which T2 caps at 4 s.
const PAST_TIMER_G_RUNGS: Duration = Duration::from_secs(12);

/// The 488s delivered to `to`.
fn refusals_to(fh: &FailoverHarness, to: std::net::SocketAddr) -> usize {
    fh.sip_entries()
        .iter()
        .filter(|e| e.to == to && e.delivered && e.opens_with("SIP/2.0 488 "))
        .count()
}

#[tokio::test(start_paused = true)]
async fn the_backup_repeats_the_relayed_488_the_dead_primary_never_sent() {
    let name = "refused-reinvite-repeated-at-the-takeover";
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let invited = requests_to(&cluster.fh, bob.addr(), "INVITE");

    let mut reinvite = dialog.reinvite(Some(OFFER)).await;
    cluster.fh.cut_signalling("alice", alice.addr());
    let mut asked = bob.receive("INVITE").await;
    let relayed = cluster.fh.turn_points().turns(&call_ref).len() + 1;
    let reached = cluster.fh.turn_points().arm(TurnAt { turn: relayed, point: TurnPoint::Applied });
    asked.respond(488, "Not Acceptable Here").await;
    let held = reached.await.expect("the backup applies the 488's turn");
    assert_eq!(held.node, placement.backup, "held where the backup applied the write");
    cluster.kill(&placement.primary, &placement.backup);
    held.release();
    assert_eq!(refusals_to(&cluster.fh, alice.addr()), 0, "the primary's 488 never left");
    cluster.fh.restore_signalling("alice", alice.addr());
    let (wire, dst) = last_request_sent(&cluster.fh, alice.addr(), &Method::Invite);
    alice.try_send_datagram(&wire, dst).await.expect("the caller's re-INVITE goes again");
    cluster.fh.advance(Duration::from_millis(200)).await;
    let asked = requests_to(&cluster.fh, bob.addr(), "INVITE") - invited;
    assert_eq!(asked, 1, "the refused re-INVITE is not relayed to the callee again");
    reinvite.expect(488).await;
    cluster.fh.advance(T1).await;
    assert!(bob.repeat_unacked_finals().await, "the primary died with the 488's ACK unsent");
    bob.receive("ACK").await;

    let (refusals, acks) =
        (refusals_to(&cluster.fh, alice.addr()), requests_to(&cluster.fh, bob.addr(), "ACK"));
    cluster.fh.advance(PAST_TIMER_G_RUNGS).await;
    assert_eq!(refusals_to(&cluster.fh, alice.addr()), refusals, "her ACK ends Timer G");
    assert_eq!(requests_to(&cluster.fh, bob.addr(), "ACK"), acks, "her ACK is relayed to no one");

    let mut bye = dialog.bye().await;
    bob.receive_tolerating("BYE", &["OPTIONS", "ACK"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
