//! **The anchored suite's quality fails a relay that keeps one packet it
//! owes.** The relay the cluster shares keeps alice's 50th packet toward
//! bob, in the middle of a call through the primary: the media measure of a
//! simulated relay accepts no packet owed kept, and fails the run, charged
//! to the relay.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use failover_harness::assert_call_fully_released;
use scenario_harness::expect_failure;
use scenario_harness::faulty_relay::Fault;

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
        relay.close().await;
        drop(proxy);
    })
    .await;
    let measured = "media-pass-through measured (charged to relay)";
    assert!(failed.panic.contains(measured), "{}", failed.panic);
    assert!(failed.panic.contains("lost-in-middle: "), "{}", failed.panic);
}
