//! **The anchored suite's quality fails a relay that keeps one packet it
//! owes.** The relay the cluster shares keeps alice's 50th packet toward
//! bob, in the middle of a call through the primary: the media measure of a
//! simulated relay accepts no packet owed kept, and fails the run, charged
//! to the relay; under the product's measure, the listener who misses that
//! packet fails the suite's listener judgement.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use failover_harness::assert_call_fully_released;
use scenario_harness::callflow::{self, Call};
use scenario_harness::faulty_relay::Fault;
use scenario_harness::{expect_failure, ListenerQuality};

use crate::anchored_relay_support::{forwarding_through, ALICE_MEDIA, ANSWER, BOB_MEDIA, OFFER};
use crate::departure_support::placed;
use crate::inflight_resend::bring_up;

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// Every datagram the relay's ports send passes but the `nth` toward `to`,
/// counted from one.
struct KeepsNth {
    to: SocketAddr,
    nth: usize,
    sent: AtomicUsize,
}

impl Fault for KeepsNth {
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        let n = self.sent.fetch_add(usize::from(dst == self.to), Ordering::SeqCst);
        let kept = dst == self.to && n.saturating_add(1) == self.nth;
        (!kept).then_some(dst)
    }
}

#[tokio::test(start_paused = true)]
async fn one_packet_the_relay_keeps_in_the_middle_fails_the_run() {
    let failed = expect_failure(async {
        let to = BOB_MEDIA.parse().unwrap();
        let fault = Arc::new(KeepsNth { to, nth: 50, sent: AtomicUsize::new(0) });
        let (mut fh, relay) = forwarding_through("anchored-relay-keeps-one", fault);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let (proxy, w_b1, w_b2) = bring_up(&mut fh).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        let (_, call_ref) = placed(&fh, &w_b1, &w_b2).await;
        let alice_media = relay.player(&fh, "alice-media", ALICE_MEDIA).await;
        let bob_media = relay.player(&fh, "bob-media", BOB_MEDIA).await;
        relay.exchange(&fh, &alice_media, &bob_media).await;
        alice_media.stop().await;
        bob_media.stop().await;
        scenario_harness::callflow::hangup(&mut dialog, &bob).await;
        fh.advance(Duration::from_millis(500)).await;
        fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
        assert_call_fully_released(&[&w_b1, &w_b2], &call_ref).await;
        fh.tear_down().await;
        relay.close().await;
        drop(proxy);
    })
    .await;
    let measured = "media-pass-through measured (charged to relay)";
    assert!(failed.panic.contains(measured), "{}", failed.panic);
    assert!(failed.panic.contains("lost-in-middle: "), "{}", failed.panic);
}

/// The address bob's voice receives at, his media bound after alice's.
const BOB_VOICE: &str = "127.0.0.1:16386";

/// The relay keeps alice's 50th packet toward bob's voice in a call through
/// the primary whose parties hear each other, the measure at the product's
/// quality, which accepts the 20 ms: bob misses them, past what the suite's
/// listener judgement accepts, and the run fails on his listener.
#[tokio::test(start_paused = true)]
async fn one_packet_the_relay_keeps_fails_the_listener_under_the_suites_quality() {
    let failed = expect_failure(async {
        let to = BOB_VOICE.parse().unwrap();
        let fault = Arc::new(KeepsNth { to, nth: 50, sent: AtomicUsize::new(0) });
        let (mut fh, relay) = forwarding_through("anchored-relay-keeps-one-heard", fault);
        fh.measure_quality(ListenerQuality::DEFAULT);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let (proxy, w_b1, w_b2) = bring_up(&mut fh).await;
        alice.media().bind().await;
        assert_eq!(bob.media().bind().await, to, "bob's voice");
        let mut dialog = Call::new(&alice, &bob, proxy.addr()).with_media().establish().await;
        let (_, call_ref) = placed(&fh, &w_b1, &w_b2).await;
        fh.advance(Duration::from_secs(2)).await;
        callflow::hangup(&mut dialog, &bob).await;
        fh.advance(Duration::from_millis(500)).await;
        fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
        assert_call_fully_released(&[&w_b1, &w_b2], &call_ref).await;
        fh.tear_down().await;
        relay.close().await;
        drop(proxy);
    })
    .await;
    let bob = failed.panic.find("bob heard alice's clip in its call 1: ");
    let bob = bob.and_then(|at| failed.panic.get(at..)).unwrap_or_default();
    let longest = "longest silence 20 ms, longest silence past the 0 ms the measure accepts";
    assert!(bob.contains(longest), "{}", failed.panic);
}
