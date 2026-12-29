//! The runner's limiter client on real sockets: a release sent from a
//! runtime of its own leaves while every thread of the runtime that sent the
//! admits is held. Real threads and a real clock, each wait far under 1 s.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use b2bua::limiter::{AdmitOutcome, LimiterEntry, LimiterHeld, ReleaseAnswer};
use call_limiter::{CallStore, LimiterConfig, LimiterMetrics, LimiterServer};
use http_net::{BackendConfig, HttpServerHandle, HttpTransport, MemoryResolver, RealHttpNetwork};
use sip_clock::Clock;
use tokio::runtime::Handle;

use super::{limiter_client, LimiterClientSettings};

/// How long the test waits for an answer that a passing run gives in a few
/// milliseconds: under the release budget, so a release stuck behind the
/// held runtime is never answered in time.
const ANSWER_WITHIN: Duration = Duration::from_millis(500);

/// While set, the task [`hold`] spawned keeps its runtime's only thread.
static HOLD: AtomicBool = AtomicBool::new(false);

/// Run `work` on `runtime` and wait for its output, at most
/// [`ANSWER_WITHIN`].
fn on<T: Send + 'static>(
    runtime: &Handle,
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> Option<T> {
    let (done, output) = mpsc::channel();
    runtime.spawn(async move {
        let _ = done.send(work.await);
    });
    output.recv_timeout(ANSWER_WITHIN).ok()
}

/// Hold `runtime`'s only thread in a poll until [`HOLD`] clears.
fn hold(runtime: &Handle) {
    HOLD.store(true, Ordering::SeqCst);
    let (held, is_held) = mpsc::channel();
    runtime.spawn(async move {
        let _ = held.send(());
        while HOLD.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    is_held.recv_timeout(ANSWER_WITHIN).expect("the runtime's thread is held");
}

/// A limiter served on loopback from `runtime`: its address, its store and
/// its binding.
fn limiter_on(runtime: &Handle) -> (SocketAddr, Arc<CallStore>, Box<dyn HttpServerHandle>) {
    let store = Arc::new(CallStore::new(LimiterConfig::default(), Clock::test_at(0)));
    let server = Arc::new(LimiterServer::new(store.clone(), LimiterMetrics::new()));
    let bound = on(runtime, async move {
        RealHttpNetwork::new().serve("127.0.0.1:0".parse().unwrap(), server).await
    });
    let handle = bound.expect("the limiter binds in time").expect("the limiter binds");
    (handle.local_addr(), store, handle)
}

/// An admit leaves a pooled connection driven by the admitting runtime;
/// with that runtime's only thread held, a release sent from another runtime
/// reaches the limiter and frees the call's set.
#[test]
fn a_release_leaves_while_the_runtime_that_sent_the_admits_is_held() {
    let served = poll_watchdog::unwatched_thread("limiter", crate::runtime::THREAD_STACK_BYTES)
        .expect("the limiter's thread starts");
    let main = poll_watchdog::unwatched_thread("main", crate::runtime::THREAD_STACK_BYTES)
        .expect("the main thread starts");
    let control = poll_watchdog::unwatched_thread("control", crate::runtime::THREAD_STACK_BYTES)
        .expect("the control thread starts");
    let (addr, store, _binding) = limiter_on(&served);
    let name = addr.to_string();
    let names = Arc::new(MemoryResolver::new());
    names.point(&name, [addr]);
    let settings = LimiterClientSettings {
        hostport: Some(name),
        timeout: Duration::from_millis(150),
        backend: BackendConfig::new(64, Duration::from_millis(150), "/v1/health"),
        refresh_timeout: Duration::from_secs(2),
        release_timeout: Duration::from_secs(2),
        boot_lookup: Duration::from_millis(200),
    };
    let transport: Arc<dyn HttpTransport> = Arc::new(RealHttpNetwork::new());
    let client = on(&main, async move { limiter_client(&settings, transport, names).await })
        .expect("the client is built in time");
    let admitting = client.clone();
    let admitted = on(&main, async move {
        let entries = [LimiterEntry { id: "x".into(), limit: 10 }];
        admitting.admit("c1#k", 1, &LimiterHeld::default(), &entries, false).await
    });
    assert_eq!(admitted, Some(AdmitOutcome::Admitted), "the admit is answered");
    assert_eq!(store.held("x"), 1, "the call is counted");

    hold(&main);
    let released = on(&control, async move { client.release(&["c1#k".to_string()]).await });
    HOLD.store(false, Ordering::SeqCst);
    assert_eq!(released, Some(ReleaseAnswer::Released), "the release is answered in time");
    assert_eq!(store.held("x"), 0, "the call's set is freed");
}
