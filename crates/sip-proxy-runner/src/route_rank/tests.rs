//! The rank a proxy gives its node, the order in which two proxies change
//! theirs, and the writes the task makes over a stand-in API server.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use sip_clock::Clock;
use sip_proxy::health::FirstView;
use sip_proxy::observability::ProxyMetrics;
use sip_proxy::registry::static_reg::StaticWorkerRegistry;
use sip_proxy::registry::{WorkerEntry, WorkerHealth};

use super::*;
use crate::discovery::static_pool;

const HOLD: Duration = Duration::from_secs(8);

fn rule(index: u8, nodes: u8, workers: usize) -> RankRule {
    RankRule { index, nodes, workers, hold: HOLD }
}

/// The node the routers choose, by the workers each proxy sees: the lowest
/// rank, and never a tie.
fn chosen(workers: usize, seen: &[usize]) -> usize {
    let nodes = u8::try_from(seen.len()).unwrap();
    let mut ranks: Vec<(u8, usize)> =
        seen.iter().zip(0u8..).map(|(s, i)| (rule(i, nodes, workers).rank(*s), i.into())).collect();
    ranks.sort_unstable();
    assert!(ranks.windows(2).all(|w| w[0].0 < w[1].0), "no tie: {ranks:?}");
    assert!(ranks.iter().all(|(rank, _)| *rank <= MAX_RANK), "{ranks:?}");
    ranks[0].1
}

#[test]
fn the_proxy_that_sees_more_workers_is_chosen_and_the_first_on_a_tie() {
    for (workers, p1, p2, first) in [
        (2, 2, 2, 0),
        (2, 1, 1, 0),
        (2, 1, 2, 1),
        (2, 2, 1, 0),
        (3, 1, 2, 1),
        (3, 2, 1, 0),
        (3, 2, 2, 0),
        (2, 3, 2, 0),
    ] {
        assert_eq!(chosen(workers, &[p1, p2]), first, "{p1} and {p2} of {workers}");
    }
    assert_eq!(chosen(3, &[1, 2, 2]), 1);
    assert_eq!(chosen(5, &[1, 2]), 1, "four missing workers of two nodes still fit");
    assert_eq!(chosen(6, &[1, 2]), 0, "past what the rank can hold, the first");
    assert_eq!(MAX_NODES, 5);
    assert_eq!(chosen(2, &[1, 1, 1, 1, 2]), 4, "the longest list still counts one worker");
}

/// What one proxy sees: the workers from each instant on, in ms, the first
/// from 0.
type Views<'a> = &'a [(u64, usize)];

/// Two proxies over `workers`, each ticked every 500 ms and written at once:
/// the node chosen at every tick.
fn chosen_over_time(workers: usize, views: [Views<'_>; 2]) -> Vec<usize> {
    let t0 = Instant::now();
    let mut proxies = [0, 1].map(|i| RouteRank::new(rule(i, 2, workers)));
    let mut ranks = [0u8; 2];
    let mut out = Vec::new();
    for ms in (0..40_000).step_by(500) {
        for (i, proxy) in proxies.iter_mut().enumerate() {
            let now = t0 + Duration::from_millis(ms);
            let seen = views[i].iter().rfind(|(from, _)| ms >= *from).unwrap().1;
            if let Some(rank) = proxy.on_view(now, seen) {
                proxy.written(now, rank);
                ranks[i] = rank;
            }
        }
        out.push(usize::from(ranks[1] < ranks[0]));
    }
    let last = views.map(|v| v.last().unwrap().1);
    assert_eq!(ranks, [0, 1].map(|i| rule(i, 2, workers).rank(last[usize::from(i)])), "settled");
    out
}

/// A worker both proxies lose or find, whichever reads it first and up to
/// the hold apart, leaves the traffic on the first node throughout, and so
/// does a second one lost or found while the first change waits.
#[tokio::test(start_paused = true)]
async fn a_worker_both_proxies_lose_or_find_never_moves_the_traffic() {
    for turned in [[1_000, 1_000], [1_000, 8_500], [8_500, 1_000]] {
        for (before, after) in [(2, 1), (1, 2)] {
            let views = turned.map(|at| [(0, before), (at, after)]);
            let chosen = chosen_over_time(2, [&views[0], &views[1]]);
            assert!(
                chosen.iter().all(|c| *c == 0),
                "{before} to {after} at {turned:?}: {chosen:?}"
            );
        }
    }
    for second in [[8_500, 9_500], [9_500, 8_500], [6_000, 7_000]] {
        for (workers, seen) in [(3, [3, 2, 1]), (2, [0, 1, 2])] {
            let views = second.map(|at| [(0, seen[0]), (1_000, seen[1]), (at, seen[2])]);
            let chosen = chosen_over_time(workers, [&views[0], &views[1]]);
            assert!(chosen.iter().all(|c| *c == 0), "{seen:?}, second at {second:?}: {chosen:?}");
        }
    }
}

/// A worse view of the first node is written once it held for the hold; a
/// better one at once, and a view that recovers in the meantime writes nothing.
#[tokio::test(start_paused = true)]
async fn a_change_is_written_after_its_wait_without_a_break() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let mut first = RouteRank::new(rule(0, 2, 2));
    assert_eq!(first.on_view(at(0), 2), Some(0), "the first rank at once");
    assert!(first.written(at(0), 0));
    assert_eq!(first.on_view(at(1_000), 1), None);
    assert_eq!(first.on_view(at(3_000), 2), None, "the view recovered");
    assert_eq!(first.on_view(at(4_000), 1), None);
    assert_eq!(first.on_view(at(10_000), 1), Some(0), "the old rank again while it waits");
    assert!(!first.written(at(10_000), 0));
    assert_eq!(first.on_view(at(11_999), 1), None);
    assert_eq!(first.on_view(at(12_000), 1), Some(2));
    first.failed();
    assert_eq!(first.on_view(at(12_500), 1), Some(2), "a write that failed is asked again");
    first.failed();
    assert_eq!(first.on_view(at(13_000), 2), Some(0), "the view recovered: the old rank again");
    assert!(!first.written(at(13_000), 0));
    assert_eq!(first.on_view(at(13_500), 2), None);
    first.written(at(14_000), 2);
    assert_eq!(first.on_view(at(14_500), 2), Some(0), "a better view at once");

    let mut second = RouteRank::new(rule(1, 2, 2));
    second.written(at(0), 1);
    assert_eq!(second.on_view(at(1_000), 1), Some(3), "a worse view at once");
    second.written(at(1_000), 3);
    assert_eq!(second.on_view(at(2_000), 2), None);
    assert_eq!(second.on_view(at(10_000), 2), Some(1));
}

#[tokio::test(start_paused = true)]
async fn an_unchanged_rank_is_written_again_every_period() {
    let t0 = Instant::now();
    let mut rank = RouteRank::new(rule(1, 2, 2));
    rank.written(t0, 1);
    assert_eq!(rank.on_view(t0 + REAPPLY_EVERY - Duration::from_millis(1), 2), None);
    assert_eq!(rank.on_view(t0 + REAPPLY_EVERY, 2), Some(1));
    assert!(!rank.written(t0 + REAPPLY_EVERY, 1), "no change");
}

/// The patches a stand-in API server took, each `(path, body)`. It answers
/// the object with the patched spec, or without the field when `prunes`.
type Patches = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

fn api(prunes: bool) -> (kube::Client, Patches) {
    let patches = Patches::default();
    let taken = patches.clone();
    let service = tower::service_fn(move |req: http::Request<kube::client::Body>| {
        let taken = taken.clone();
        async move {
            assert_eq!(req.method(), http::Method::PATCH);
            let path = req.uri().path().to_string();
            let sent = req.into_body().collect().await.unwrap().to_bytes();
            let sent: serde_json::Value = serde_json::from_slice(&sent).unwrap();
            let mut spec = serde_json::json!({ "aggregationLength": 32 });
            let rank = &sent["spec"]["asPathPrepend"];
            if !prunes && !rank.is_null() {
                spec["asPathPrepend"] = rank.clone();
            }
            let object = serde_json::json!({
                "apiVersion": "metallb.io/v1beta1",
                "kind": "BGPAdvertisement",
                "metadata": { "name": path.rsplit('/').next(), "namespace": "lb" },
                "spec": spec,
            });
            taken.lock().unwrap().push((path, sent));
            Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from(object.to_string()))))
        }
    });
    (kube::Client::new(service, "lb"), patches)
}

fn advertisements(client: kube::Client) -> Arc<KubeAdvertisements> {
    let names = vec!["vip-in-n1".to_string(), "vip-out-n1".to_string()];
    Arc::new(KubeAdvertisements::over(client, "lb".to_string(), names))
}

fn sources(health: [WorkerHealth; 2], view: Arc<FirstView>) -> RankSources {
    let entries = static_pool("w0@10.0.0.1:5060,w1@10.0.0.2:5060", Clock::test_at(0))
        .unwrap()
        .registry
        .snapshot()
        .iter()
        .zip(health)
        .map(|(w, health)| WorkerEntry { health, ..w.clone() })
        .collect();
    RankSources {
        registry: Arc::new(StaticWorkerRegistry::from_entries_with_clock(
            entries,
            Clock::test_at(0),
        )),
        first_view: view,
        metrics: Arc::new(ProxyMetrics::new()),
    }
}

/// Nothing is written before the first worker view. Then both faces take the
/// rank, a slow worker counted as seen and a dead one as missing.
#[tokio::test(start_paused = true)]
async fn the_task_writes_both_faces_from_the_first_view_on() {
    let (client, patches) = api(false);
    let view = FirstView::pending();
    let sources = sources([WorkerHealth::Slow, WorkerHealth::Dead], view.clone());
    let metrics = sources.metrics.clone();
    let task = spawn(rule(0, 2, 2), sources, advertisements(client));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(patches.lock().unwrap().is_empty(), "no view, no rank");
    view.latch();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let base = "/apis/metallb.io/v1beta1/namespaces/lb/bgpadvertisements";
    let body = serde_json::json!({ "spec": { "asPathPrepend": 2 } });
    assert_eq!(
        *patches.lock().unwrap(),
        [(format!("{base}/vip-in-n1"), body.clone()), (format!("{base}/vip-out-n1"), body)]
    );
    assert!(metrics.prometheus_text().contains("sip_proxy_route_rank 2\n"));
    task.abort();
}

/// Rank 0 removes the field, whose least value is 1.
#[tokio::test(start_paused = true)]
async fn rank_zero_removes_the_field() {
    let (client, patches) = api(false);
    advertisements(client).write(0).await.expect("written");
    let body = serde_json::json!({ "spec": { "asPathPrepend": null } });
    let sent: Vec<_> = patches.lock().unwrap().iter().map(|(_, sent)| sent.clone()).collect();
    assert_eq!(sent, [body.clone(), body]);
}

/// A MetalLB that does not know the field drops it from the object: the
/// write is a failure, counted and tried again.
#[tokio::test(start_paused = true)]
async fn a_rank_the_object_does_not_keep_is_a_failed_write() {
    let (client, patches) = api(true);
    let refusal = advertisements(client.clone()).write(1).await.expect_err("pruned");
    assert!(refusal.contains("vip-in-n1") && refusal.contains("0.16.2"), "{refusal}");
    patches.lock().unwrap().clear();
    let sources = sources([WorkerHealth::Alive; 2], FirstView::given());
    let metrics = sources.metrics.clone();
    assert!(metrics.prometheus_text().contains("\nsip_proxy_route_rank NaN\n"), "none written");
    let task = spawn(rule(1, 2, 2), sources, advertisements(client));
    tokio::time::sleep(Duration::from_millis(1_250)).await;
    assert_eq!(patches.lock().unwrap().len(), 3, "one per tick, the second face not tried");
    let text = metrics.prometheus_text();
    assert!(text.contains("sip_proxy_route_rank_write_failures_total 3\n"), "{text}");
    assert!(text.contains("\nsip_proxy_route_rank NaN\n"), "none written: {text}");
    task.abort();
}

/// An API server that never answers is a failed write at the bound.
#[tokio::test(start_paused = true)]
async fn a_silent_api_server_is_a_failed_write_at_the_bound() {
    let service = tower::service_fn(|_: http::Request<kube::client::Body>| {
        std::future::pending::<Result<http::Response<Full<Bytes>>, Infallible>>()
    });
    let refusal = advertisements(kube::Client::new(service, "lb")).write(1).await;
    assert_eq!(refusal, Err("no answer within 2000 ms".to_string()));
}
