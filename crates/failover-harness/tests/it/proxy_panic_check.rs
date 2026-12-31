//! The teardown covers the front proxy too: a panic it contained fails a run
//! that does not declare it.

use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::BOB;

#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: a turn panicked on the proxy")]
async fn an_undeclared_panic_of_the_proxy_fails_the_teardown() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let cluster = Cluster::start("r3-proxy-panic", &recipe).await;
    cluster.proxy.metrics().record_handling_panic();
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
async fn a_declared_panic_of_the_proxy_passes_the_teardown() {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let cluster = Cluster::start("r3-proxy-panic-declared", &recipe).await;
    cluster.proxy.metrics().record_handling_panic();
    cluster.fh.expect_handler_panics();
    cluster.fh.tear_down().await;
}
