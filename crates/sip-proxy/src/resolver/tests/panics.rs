//! A panic in a lookup's task costs the packet it came on, or that lookup: the name and the
//! share it counts against go back to the others.

use super::*;

/// Panics on its first lookups of a name, then leads every name to [`dst`].
struct PanicsFirst {
    left: AtomicU64,
}

#[async_trait]
impl HostResolver for PanicsFirst {
    async fn resolve(&self, _host: &str, _port: u16, _deadline: Instant) -> Vec<SocketAddr> {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let due = self.left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        assert!(due.is_err(), "expected: injected");
        vec![dst()]
    }
}

fn sent(ep: &CapturingEndpoint) -> Vec<String> {
    let sent = ep.sent.lock().unwrap();
    sent.iter().map(|(bytes, _)| String::from_utf8_lossy(bytes).into_owned()).collect()
}

/// Of three packets waiting on a name, looked up ahead or for the first of them, the send of
/// one panics: the two others leave, and so does a later one.
#[tokio::test(start_paused = true)]
async fn a_packet_whose_send_panics_costs_that_packet_alone() {
    for ahead in [true, false] {
        let resolver = Arc::new(FakeResolver::slow(dst(), Duration::from_millis(1_000)));
        let (fwd, ep, _metrics) = forwarder(resolver, ResolverConfig::default());
        let told = unsent(&fwd);
        let target = ProxyAddr::new("uas.example", 5060);
        if ahead {
            fwd.prewarm(vec![target.clone()]);
            settle().await;
        }
        let panics: OnSent = Arc::new(|_| panic!("expected: injected"));
        fwd.send(b"one", &target, "one", None).await;
        fwd.send(b"panics", &target, "panics", Some(panics)).await;
        fwd.send(b"two", &target, "two", None).await;
        tokio::time::sleep(Duration::from_secs(300)).await;
        fwd.send(b"later", &target, "later", None).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(sent(&ep), ["one", "two", "later"], "looked up ahead: {ahead}");
        assert_eq!(*told.lock().unwrap(), ["panics"], "it leaves for nowhere");
    }
}

/// The lookup of a name ahead of its use panics: the packet that waits on it leaves for
/// nowhere, and a later one finds the name.
#[tokio::test(start_paused = true)]
async fn a_lookup_ahead_that_panics_frees_its_name() {
    let resolver = Arc::new(PanicsFirst { left: AtomicU64::new(1) });
    let (fwd, ep, _metrics) = forwarder(resolver, ResolverConfig::default());
    let told = unsent(&fwd);
    let target = ProxyAddr::new("uas.example", 5060);
    fwd.prewarm(vec![target.clone()]);
    settle().await;
    fwd.send(b"waits", &target, "one", None).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(*told.lock().unwrap(), ["waits"]);
    fwd.send(b"later", &target, "other", None).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(sent(&ep), ["later"]);
}

/// The lookups a call holds its share of all panic: it has its share again.
#[tokio::test(start_paused = true)]
async fn the_lookups_of_a_call_that_panic_count_against_it_no_more() {
    let cfg = ResolverConfig::default();
    let share = cfg.max_per_call;
    let resolver = Arc::new(PanicsFirst { left: AtomicU64::new(share as u64) });
    let (fwd, ep, metrics) = forwarder(resolver, cfg);
    for n in 0..share {
        fwd.send(b"lost", &ProxyAddr::new(format!("n{n}.example"), 5060), CALL, None).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    fwd.send(b"later", &ProxyAddr::new("uas.example", 5060), CALL, None).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(metrics.named_send_count("dropped_call_share"), 0);
    assert_eq!(sent(&ep), ["later"]);
}
