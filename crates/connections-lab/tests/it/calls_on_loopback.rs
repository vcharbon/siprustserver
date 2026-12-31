//! Calls through the lab's proxy and worker, both parties on connections they opened to
//! the two outside addresses.

use std::ops::RangeInclusive;
use std::time::Duration;

use connections_lab::node::clock;
use serde_json::Value;
use tokio::time::sleep;

use crate::lab::{served, Lab};

fn is_whole(call: &Value) -> bool {
    call["producer_verdict"].as_str().is_some_and(|verdict| verdict.starts_with("ok:"))
}

async fn every_call_is_whole(transport: &'static str, net: u8) {
    let lab = Lab::over(transport, net);
    let (_worker, mut proxy) = (lab.worker(), lab.proxy(0));
    served(&lab).await;
    let flags = ["--scenario", "basic_call=1", "--cps", "20", "--duration", "3"];
    let report = lab.generated(&flags).await;
    assert!(report.calls.len() >= 40, "{} calls placed", report.calls.len());
    let hurt: Vec<_> = report.calls.iter().filter(|call| !is_whole(call)).collect();
    assert!(hurt.is_empty(), "over {transport}: {hurt:#?}");
    assert_eq!(
        report.own_connections(0..=i64::MAX),
        (6, 0),
        "one each to either address, none ended"
    );
    assert!(proxy.is_up());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn calls_over_tcp_are_whole() {
    every_call_is_whole("tcp", 71).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn calls_over_tls_are_whole() {
    every_call_is_whole("tls", 72).await;
}

/// Whether `call` was up, and crossed no message, all through `silence`, or until the
/// server itself cut it.
fn was_silent(call: &Value, silence: &RangeInclusive<i64>) -> bool {
    let instants = |key: &str| call[key].as_array().expect("instants").iter();
    let answered = call["answered_at_ms"].as_i64().is_some_and(|at| at < *silence.start());
    let ended = call["ended_at_ms"].as_i64().unwrap_or(0);
    let until = if call["ending"] == "cut" { ended - 1_000 } else { *silence.end() };
    let silence = *silence.start()..=until;
    let spoke =
        instants("messages_at_ms").any(|at| at.as_i64().is_some_and(|at| silence.contains(&at)));
    answered && ended > until && !spoke
}

/// The proxy that holds every connection is killed, and another takes both addresses: a
/// call silent from 100 ms before to 3 s after goes on. It is far under the 30 s a crash is
/// allowed: here the kernel tells both parties at once.
async fn a_silent_call_outlives_its_proxy(transport: &'static str, net: u8) {
    let lab = Lab::over(transport, net);
    let (_worker, mut first) = (lab.worker(), lab.proxy(0));
    served(&lab).await;
    let flags =
        ["--scenario", "long_call=1", "--cps", "10", "--duration", "9", "--long-hold-secs", "6"];
    let loss = async {
        sleep(Duration::from_secs(6)).await;
        let before = clock().now_ms();
        first.kill();
        let second = lab.proxy(1);
        (before, clock().now_ms(), second)
    };
    let (report, (before, after, _second)) = tokio::join!(lab.generated(&flags), loss);
    let silence = before - 100..=after + 3_000;
    let silent: Vec<_> = report.calls.iter().filter(|call| was_silent(call, &silence)).collect();
    assert!(silent.len() >= 5, "{} silent of {}", silent.len(), report.calls.len());
    let hurt: Vec<_> = silent.iter().filter(|call| !is_whole(call)).collect();
    assert!(hurt.is_empty(), "over {transport}: {hurt:#?}");
    assert_eq!(
        report.own_connections(0..=i64::MAX),
        (12, 6),
        "each party connected again to either address, once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn a_silent_call_over_tcp_outlives_its_proxy() {
    a_silent_call_outlives_its_proxy("tcp", 73).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn a_silent_call_over_tls_outlives_its_proxy() {
    a_silent_call_outlives_its_proxy("tls", 74).await;
}

/// The proxy that holds every connection is stopped, and another takes both addresses once
/// it is gone: it closes each connection cleanly, and a call silent from 100 ms before the
/// first of them ends to 1 s after the other proxy starts goes on. Here the addresses move
/// after the close, not before it as in a cluster.
async fn a_silent_call_outlives_a_proxy_that_stops(transport: &'static str, net: u8) {
    let lab = Lab::over(transport, net);
    let (_worker, mut first) = (lab.worker(), lab.proxy(0));
    served(&lab).await;
    let flags =
        ["--scenario", "long_call=1", "--cps", "10", "--duration", "8", "--long-hold-secs", "12"];
    let loss = async {
        sleep(Duration::from_secs(3)).await;
        first.stop().await;
        let second = lab.proxy(1);
        (clock().now_ms(), second)
    };
    let (report, (after, _second)) = tokio::join!(lab.generated(&flags), loss);
    let ends = report.own_ends();
    assert!(ends.iter().all(|(_, how)| *how == "closed"), "over {transport}: {ends:?}");
    let before = ends.iter().map(|(at, _)| *at).min().expect("the proxy closes them");
    let silence = before - 100..=after + 1_000;
    let silent: Vec<_> = report.calls.iter().filter(|call| was_silent(call, &silence)).collect();
    assert!(silent.len() >= 20, "{} silent of {}", silent.len(), report.calls.len());
    let hurt: Vec<_> = silent.iter().filter(|call| !is_whole(call)).collect();
    assert!(hurt.is_empty(), "over {transport}: {hurt:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn a_silent_call_over_tcp_outlives_a_proxy_that_stops() {
    a_silent_call_outlives_a_proxy_that_stops("tcp", 75).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn a_silent_call_over_tls_outlives_a_proxy_that_stops() {
    a_silent_call_outlives_a_proxy_that_stops("tls", 76).await;
}
