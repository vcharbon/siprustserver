//! What a call holds of the lookups and of the wait on a name, and which count a packet past
//! it takes.

use super::*;

/// How long a lookup that never returns takes here.
const HUNG: Duration = Duration::from_secs(3_600);

fn name(n: usize) -> ProxyAddr {
    ProxyAddr::new(format!("n{n}.example"), 5060)
}

/// No lookup is free, a call holding them all: its next packet is counted past its share, and
/// another call's as finding none.
#[tokio::test(start_paused = true)]
async fn a_packet_past_its_call_s_share_is_counted_so_while_no_lookup_is_free() {
    let cfg = ResolverConfig { max_in_flight: 4, max_per_call: 4, ..Default::default() };
    let (fwd, _ep, metrics) = forwarder(Arc::new(FakeResolver::slow(dst(), HUNG)), cfg);
    for n in 0..5 {
        fwd.send(b"pkt", &name(n), CALL, None).await;
    }
    fwd.send(b"pkt", &name(5), "other", None).await;
    assert_eq!(metrics.named_send_count("dropped_call_share"), 1);
    assert_eq!(metrics.named_send_count("dropped_in_flight"), 1);
}

/// The wait on a name is full, a call holding its share of it: its next packet is counted past
/// its share, and another call's as finding no room.
#[tokio::test(start_paused = true)]
async fn a_packet_past_its_call_s_share_of_a_full_wait_is_counted_so() {
    let cfg =
        ResolverConfig { max_waiting_per_name: 2, max_waiting_per_call: 2, ..Default::default() };
    let (fwd, _ep, metrics) = forwarder(Arc::new(FakeResolver::slow(dst(), HUNG)), cfg);
    for call in [CALL, CALL, CALL, "other"] {
        fwd.send(b"pkt", &name(0), call, None).await;
    }
    assert_eq!(metrics.named_send_count("dropped_call_share"), 1);
    assert_eq!(metrics.named_send_count("dropped_in_flight"), 1);
}

/// The name a call alone uses is refreshed five times: each refresh that returned counts
/// against the call no more, and its new names are looked up.
#[tokio::test(start_paused = true)]
async fn the_refreshes_that_returned_leave_a_call_its_share() {
    let resolver = Arc::new(FakeResolver::answering(dst()));
    let (fwd, ep, metrics) = forwarder(resolver, ResolverConfig::default());
    for _ in 0..6 {
        fwd.send(b"used", &name(0), CALL, None).await;
        settle().await;
        fwd.send(b"used", &name(0), CALL, None).await;
        tokio::time::sleep(Duration::from_millis(55_100)).await;
    }
    assert!(metrics.resolver_refresh_count("refreshed") >= 5);
    fwd.send(b"new", &name(1), CALL, None).await;
    settle().await;
    let sent = ep.sent.lock().unwrap();
    assert_eq!(sent.iter().filter(|(bytes, _)| bytes == b"new").count(), 1);
}
