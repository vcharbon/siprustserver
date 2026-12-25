//! **A message that panics as its call's outbox sends it costs that message
//! alone.** The replication from the primary to its backup is slowed, so a
//! turn's messages leave on the call's outbox after the turn returned
//! (ADR-0055 §3), and the first of them panics. The rest of the turn leaves,
//! the panic is counted once, and the call ends released on both nodes, its
//! limiter set too, with one CDR (ADR-0020 X6).

use std::time::Duration;

use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_released, total_cdrs_for};
use scenario_harness::Agent;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// How long each way of the replication takes: a turn's entry waits for the
/// round trip, under the hold's cap.
const LAG_MS: u64 = 20;

/// The cluster, its parties, and the ordinals the next call is placed on.
struct Scene {
    cluster: Cluster,
    alice: Agent,
    bob: Agent,
}

/// A cluster on which alice's next call lives on `b1`, counted by the limiter.
async fn scene(name: &str) -> Scene {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let cluster = Cluster::start(name, &recipe).await;
    cluster.fh.expect_handler_panics();
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    cluster.place_next_call(&alice, "b1");
    Scene { cluster, alice, bob }
}

impl Scene {
    fn slow_the_replication(&mut self) {
        self.cluster.fh.delay("b1", "b2", LAG_MS);
        self.cluster.fh.delay("b2", "b1", LAG_MS);
    }

    /// The call of `call_ref` is over on both nodes: one panic counted, one
    /// CDR, nothing held.
    async fn ends(self, call_ref: &str) {
        let Scene { cluster, alice, bob } = self;
        let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(call_ref).await).await;
        assert!(clear, "the cluster forgets the call, its limiter set too");
        cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
        let panics = cluster.node("b1").metrics().handler_panics_total();
        assert_eq!(panics, 1, "the panic is counted once");
        assert_eq!(total_cdrs_for(&cluster.nodes(), call_ref), 1, "one CDR");
        assert_call_fully_released(&cluster.nodes(), call_ref).await;
        cluster.fh.tear_down().await;
    }
}

/// alice hangs up, and the 200 to her BYE panics on the outbox: bob is sent
/// his BYE all the same.
#[tokio::test(start_paused = true)]
async fn the_messages_behind_a_panicked_one_leave_the_outbox() {
    let mut s = scene("panic-on-the-outbox").await;
    let proxy = s.cluster.proxy.addr();
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(proxy).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.cluster.fh.advance(Duration::from_millis(300)).await;
    let call_ref = s.cluster.node("b1").scan_primary("b1").pop().expect("b1 holds the call");
    s.slow_the_replication();

    s.cluster.fh.turn_points().fail_next_send("b1");
    let mut bye = dialog.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    s.cluster.fh.advance(Duration::from_secs(1)).await;
    assert!(s.alice.repeat_unanswered_requests().await, "alice's BYE went unanswered");
    bye.expect(481).await;
    s.ends(&call_ref).await;
}

/// bob refuses the call, and the final that ends it panics on the outbox:
/// alice is sent it again, and the call's limiter set is released.
#[tokio::test(start_paused = true)]
async fn the_turn_that_ends_the_call_releases_it_past_a_panicked_final() {
    let mut s = scene("panic-on-the-outbox-at-the-end").await;
    let proxy = s.cluster.proxy.addr();
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(proxy).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    call.expect(100).await;
    s.cluster.fh.advance(Duration::from_millis(300)).await;
    let call_ref = s.cluster.node("b1").scan_primary("b1").pop().expect("b1 holds the call");
    s.slow_the_replication();

    s.cluster.fh.turn_points().fail_next_send("b1");
    uas.respond(486, "Busy Here").await;
    call.expect(486).await;
    s.ends(&call_ref).await;
}
