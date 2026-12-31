//! The release queue and the refresh batch over the limiter's own server: a
//! batch of the longest keys is accepted, and a call the limiter answers with
//! an error holds none of the others.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use call_limiter::{CallStore, LimiterConfig, LimiterMetrics, LimiterServer};
use http_net::{HttpRequest, HttpResponse, HttpServerHandle, HttpService, HttpTransport};
use http_net_testkit::SimulatedHttpNetwork;
use sip_clock::Clock;

use super::http::HttpCallLimiter;
use super::lease::LimiterLease;
use super::refresh_batch::{RefreshBatch, RefreshBatchConfig};
use super::release_queue::{ReleaseQueue, ReleaseQueueConfig};
use super::testkit::held_of;
use crate::metrics::B2buaMetrics;

/// Near the longest Call-ID one datagram carries.
const LONGEST: usize = 60_000;
/// Enough keys of [`LONGEST`] bytes to pass the server's body limit at once.
const PAST_THE_LIMIT: usize = 200;
const LEASE: Duration = Duration::from_secs(120);
const TICK: Duration = Duration::from_secs(1);
/// The call the limiter answers with an error, whatever else a request names.
const REFUSED: &str = "refused-call";

/// The limiter's server, answering `status` to a request that names
/// [`REFUSED`].
struct Refusing {
    limiter: LimiterServer,
    status: u16,
}

#[async_trait]
impl HttpService for Refusing {
    async fn handle(&self, req: HttpRequest) -> HttpResponse {
        if String::from_utf8_lossy(&req.body).contains(REFUSED) {
            return HttpResponse::status(self.status);
        }
        self.limiter.handle(req).await
    }
}

struct Rig {
    store: Arc<CallStore>,
    releases: Arc<ReleaseQueue>,
    refreshes: Arc<RefreshBatch>,
    _server: Box<dyn HttpServerHandle>,
}

/// A worker's queue and batch sending to a limiter that answers `status` to a
/// request naming [`REFUSED`].
async fn rig(status: u16) -> Rig {
    let net = SimulatedHttpNetwork::new();
    let addr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
    let store = Arc::new(CallStore::new(LimiterConfig::default(), Clock::test_at(0)));
    let limiter = LimiterServer::new(store.clone(), LimiterMetrics::new());
    let server = net.serve(addr, Arc::new(Refusing { limiter, status })).await.unwrap();
    let client = Arc::new(HttpCallLimiter::new(Arc::new(net), addr, Duration::from_millis(150)));
    let lease = LimiterLease::starting_at(LEASE);
    let config = ReleaseQueueConfig { lease: lease.clone(), cap: 10_000 };
    let releases = ReleaseQueue::new(client.clone(), config, B2buaMetrics::new());
    let config = RefreshBatchConfig { tick: TICK, max: 1_000, lease, cap: 10_000 };
    let refreshes = RefreshBatch::new(client, config, B2buaMetrics::new(), |_| {});
    tokio::spawn(releases.clone().run());
    tokio::spawn(refreshes.clone().run());
    Rig { store, releases, refreshes, _server: server }
}

impl Rig {
    /// The limiter holds a set for each of `keys`, and the calls all end at
    /// once.
    fn end_at_once(&self, keys: &[String]) {
        for key in keys {
            self.store.refresh(
                key,
                1,
                &[call_limiter::wire::AdmitEntry { id: "x".into(), limit: 9 }],
            );
        }
        assert_eq!(self.store.calls(), keys.len(), "every call is counted");
        for key in keys {
            self.releases.push(key);
        }
    }

    /// The refreshes of `keys` fall due at once; the limiter, which lost its
    /// sets, holds each call refreshed again.
    fn refresh_at_once(&self, keys: &[String]) {
        for key in keys {
            self.refreshes.mark(key, key, &held_of(&["x".into()]));
        }
    }
}

fn longest_keys() -> Vec<String> {
    (0..PAST_THE_LIMIT).map(|i| format!("{i:0>LONGEST$}")).collect()
}

/// [`REFUSED`] first, then `others` calls.
fn refused_and(others: usize) -> Vec<String> {
    std::iter::once(REFUSED.to_string()).chain((0..others).map(|i| format!("call-{i}"))).collect()
}

#[tokio::test(start_paused = true)]
async fn a_release_batch_of_the_longest_keys_is_accepted() {
    let r = rig(400).await;
    r.end_at_once(&longest_keys());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(r.store.calls(), 0, "every set is released");
    assert_eq!(r.releases.waiting(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_refresh_batch_of_the_longest_keys_is_accepted() {
    let r = rig(400).await;
    r.refresh_at_once(&longest_keys());
    tokio::time::sleep(TICK * 2).await;
    assert_eq!(r.store.calls(), PAST_THE_LIMIT, "every call is refreshed");
    assert_eq!(r.refreshes.due(), 0);
}

/// Whatever the error, the other calls are released within seconds, and the
/// refused one is given up long before its lease ends.
#[tokio::test(start_paused = true)]
async fn a_release_the_limiter_refuses_holds_no_other() {
    for status in [400, 413, 500] {
        let r = rig(status).await;
        r.end_at_once(&refused_and(1_500));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(r.store.calls(), 1, "{status}: every other call is released");
        assert_eq!(r.releases.waiting(), 0, "{status}: the refused one is given up");
        r.releases.push("call-later");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(r.releases.waiting(), 0, "{status}: a later release leaves at once");
    }
}

#[tokio::test(start_paused = true)]
async fn a_refresh_the_limiter_refuses_holds_no_other() {
    for status in [400, 413, 500] {
        let r = rig(status).await;
        r.refresh_at_once(&refused_and(1_500));
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(r.store.calls(), 1_500, "{status}: every other call is refreshed");
        assert_eq!(r.refreshes.due(), 0, "{status}: the refused one is given up");
    }
}
