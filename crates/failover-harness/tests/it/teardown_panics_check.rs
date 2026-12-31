//! The teardown covers all that panics in a run and is contained, to its very
//! end: while the last copies lapse, under the parser of a front proxy, in a
//! task a process restarts, and in the tasks that send to a worker's media
//! relay, its process gone since.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, Open, Probe, Unreachable,
};
use b2bua::supervise::{GAUGE_SAMPLER, RESTARTS};
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::FailoverHarness;

use crate::anchored_support::SharedRelay;
use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::departure_support::placed;
use crate::inflight_resend::bring_up;

async fn quiet_cluster(name: &str) -> Cluster {
    Cluster::start(name, &ClusterRecipe::routing_to(BOB.parse().unwrap())).await
}

/// The step panics once the run's calls are judged, as the reap evicts the
/// last copies.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: a turn panicked on b1#g1")]
async fn a_panic_as_the_last_copies_lapse_fails_the_teardown() {
    let cluster = quiet_cluster("teardown-late-panic").await;
    let metrics = cluster.node("b1").metrics().clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        metrics.bump_replica_reap_panic();
    });
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: a turn panicked on the proxy")]
async fn a_datagram_that_panics_the_proxys_parser_fails_the_teardown() {
    let cluster = quiet_cluster("teardown-proxy-parser-panic").await;
    cluster.proxy.metrics().record_parse_panic();
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "shell defect: 1 poisoned lock(s) recovered or task(s) restarted")]
async fn a_restarted_task_fails_the_teardown() {
    let cluster = quiet_cluster("teardown-task-restarted").await;
    RESTARTS.restarted(GAUGE_SAMPLER);
    cluster.fh.tear_down().await;
}

/// The shared relay, the first send to it panicking.
struct PanicsOnce(SharedRelay, AtomicBool);

#[async_trait]
impl AnchorPort for PanicsOnce {
    fn pair(&self) -> &str {
        self.0.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.0.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        assert!(self.1.swap(true, Ordering::SeqCst), "probe: the send panics");
        self.0.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.0.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.0.probe().await
    }
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: a turn panicked on b")]
async fn a_send_to_the_relay_that_panicked_on_a_process_gone_since_fails_the_teardown() {
    let relay = Arc::new(PanicsOnce(SharedRelay::default(), AtomicBool::new(false)));
    let mut fh = FailoverHarness::new("teardown-relay-panic", &["b1", "b2"])
        .with_worker_anchor(relay.clone());
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up(&mut fh).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let (primary, _) = placed(&fh, &w_b1, &w_b2).await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(40)).await;
    assert_eq!(relay.0.held(), Vec::<String>::new(), "the session was released since");
    if primary == "b1" { &mut w_b1 } else { &mut w_b2 }.crash();
    fh.tear_down().await;
}
