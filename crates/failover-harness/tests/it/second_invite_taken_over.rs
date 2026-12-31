//! **The second INVITE a 422 drew goes on after its node is lost** (RFC 4028
//! §7.3, ADR-0094). The record names the INVITE bob was dialled with again, its
//! bound and the one it replaced, so the backup takes his answer to the second,
//! and a copy of his 422 to the first is acknowledged there and refuses nothing.
//!
//! ```text
//!   alice ─INVITE─▶ b1 ─INVITE 1─▶ bob ─422 (Min-SE: 1200)─▶ b1 ─ACK─▶ bob
//!                   b1 ─INVITE 2─▶ bob
//!                   ✗ b1 killed ✗
//!   bob ─422 to 1, again─▶ b2 ─ACK 1─▶ bob
//!   bob ─200 to 2─▶ b2 ─200─▶ alice
//! ```
//!
//! Beyond the failover sweep: an INVITE refused and dialled again on its leg.

use std::time::Duration;

use call::RefreshedBy;
use failover_harness::cluster::Cluster;
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, FailoverHarness};
use scenario_harness::Agent;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::own_session_timer_taken_over::recipe;

/// The last message `from` sent that opens with `start`, and where to.
fn last_sent(fh: &FailoverHarness, from: &Agent, start: &str) -> (Vec<u8>, std::net::SocketAddr) {
    let sent = fh.sip_entries().into_iter().rfind(|e| e.from == from.addr() && e.opens_with(start));
    sent.map(|e| (e.raw, e.to)).unwrap_or_else(|| panic!("{start} was sent"))
}

#[tokio::test(start_paused = true)]
async fn the_second_invite_is_answered_at_the_backup() {
    let name = "second-invite-taken-over";
    let mut cluster = Cluster::start(name, &recipe()).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placed = cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    call.expect(100).await;
    let mut first = bob.receive("INVITE").await;
    first.respond(422, "Session Interval Too Small").with_header("Min-SE", "1200").await;
    bob.receive("ACK").await;
    let mut second = bob.receive("INVITE").await;
    second.respond(100, "Trying").await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let dialled = |cluster: &Cluster, node: &str| {
        let call = cluster.node(node).live_call(&call_ref).expect("it serves the call");
        let invite = call.b_legs[0].invite.clone().expect("the dialled INVITE");
        (invite.outbound_cseq, invite.deadline_ms.expect("its bound"))
    };
    let at_the_primary = dialled(&cluster, &placed.primary);
    assert_eq!(at_the_primary.0, 2);

    cluster.kill(&placed.primary, &placed.backup);
    cluster.fh.advance(Duration::from_millis(300)).await;
    assert_eq!(dialled(&cluster, &placed.backup), at_the_primary);
    let (refusal, to) = last_sent(&cluster.fh, &bob, "SIP/2.0 422 ");
    bob.try_send_datagram(&refusal, to).await.expect("the copy leaves");
    cluster.fh.advance(Duration::from_millis(300)).await;
    let answered = bob.receive("ACK").await;
    assert_eq!(answered.request().cseq().seq(), 1, "the copy is acknowledged");
    assert!(alice.take_queued().await.is_none(), "and refuses nothing");

    second.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut hers = call.ack().await;
    assert_eq!(bob.receive("ACK").await.request().cseq().seq(), 2);
    let served = cluster.node(&placed.backup).live_call(&call_ref).expect("it serves the call");
    assert_eq!(served.b_legs.len(), 1, "bob was dialled on one leg");
    let running = served.b_legs[0].session_timer.as_ref().and_then(|timer| timer.running);
    let running = running.map(|r| (r.interval_sec, r.refresher));
    assert_eq!(running, Some((1200, RefreshedBy::Us)));

    let mut bye = hers.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    let drained = async || cluster.is_clear_of(&call_ref).await;
    assert!(cluster.fh.settle_terminal(drained).await, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
