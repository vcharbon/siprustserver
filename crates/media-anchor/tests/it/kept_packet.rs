//! A relay that keeps a packet it owes fails the anchored call's run: the
//! packet reached the relay with both legs settled and open toward the far
//! party, and never left it. The finding is the relay's, charged to it by
//! its name, not to the party that sent the packet.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua_harness::{callflow, B2buaSut};
use scenario_harness::run::RunReport;
use scenario_harness::{expect_failure, Harness, WaiverScope};
use sip_net::{
    BindError, BindUdpOpts, RecvTap, SendError, SendTap, SignalingNetwork, SocketBuffers,
    UdpEndpoint, UdpEndpointCounters, UdpPacket, UndeliveredPacket,
};

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, OFFER};

/// The datagram toward bob the test relay keeps, counted from one: one in
/// the middle of alice's clip.
const KEPT: usize = 10;

/// The relay's network: every datagram its ports send passes but the
/// [`KEPT`]th toward `to`, which no port sends, so no record shows it.
struct Keeping {
    inner: Arc<dyn SignalingNetwork>,
    to: SocketAddr,
    sent: Arc<AtomicUsize>,
}

#[async_trait]
impl SignalingNetwork for Keeping {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let inner = self.inner.bind_udp(opts).await?;
        Ok(Box::new(KeepingEndpoint { inner, to: self.to, sent: self.sent.clone() }))
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        self.inner.drain_undeliverable().await
    }

    fn transit_delay_ms(&self) -> Option<u64> {
        self.inner.transit_delay_ms()
    }

    fn in_flight(&self) -> i64 {
        self.inner.in_flight()
    }

    fn bump_in_flight(&self, delta: i64) {
        self.inner.bump_in_flight(delta)
    }

    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.inner.queue_depths()
    }

    async fn await_in_flight(&self, timeout: Duration) {
        self.inner.await_in_flight(timeout).await
    }
}

/// One port of the test relay: its sends toward `to` counted, the
/// [`KEPT`]th kept.
struct KeepingEndpoint {
    inner: Box<dyn UdpEndpoint>,
    to: SocketAddr,
    sent: Arc<AtomicUsize>,
}

#[async_trait]
impl UdpEndpoint for KeepingEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        if dst == self.to && self.sent.fetch_add(1, Ordering::SeqCst) + 1 == KEPT {
            return Ok(());
        }
        self.inner.send_to(buf, dst).await
    }
    async fn recv(&self) -> Option<UdpPacket> {
        self.inner.recv().await
    }
    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.inner.peek_queued()
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.inner.try_recv()
    }
    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }
    fn egress_local_addr(&self, dst: SocketAddr) -> SocketAddr {
        self.inner.egress_local_addr(dst)
    }
    fn queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }
    fn queue_wait(&self) -> Duration {
        self.inner.queue_wait()
    }
    fn queue_max(&self) -> usize {
        self.inner.queue_max()
    }
    fn counters(&self) -> UdpEndpointCounters {
        self.inner.counters()
    }
    fn socket_buffers(&self) -> Option<SocketBuffers> {
        self.inner.socket_buffers()
    }
    fn install_recv_tap(&self, tap: RecvTap) -> bool {
        self.inner.install_recv_tap(tap)
    }
    fn install_send_tap(&self, tap: SendTap) -> bool {
        self.inner.install_send_tap(tap)
    }
}

/// The recorded network `recorded` as the test relay binds through it,
/// keeping one datagram toward bob.
fn keeping_one_toward_bob(recorded: Arc<dyn SignalingNetwork>) -> Arc<dyn SignalingNetwork> {
    keeping_one_toward(BOB_MEDIA.parse().unwrap())(recorded)
}

/// The network a test relay binds through: the recorded one, keeping the
/// [`KEPT`]th datagram toward `to`.
pub fn keeping_one_toward(
    to: SocketAddr,
) -> impl FnOnce(Arc<dyn SignalingNetwork>) -> Arc<dyn SignalingNetwork> {
    move |recorded| Arc::new(Keeping { inner: recorded, to, sent: Arc::default() })
}

/// Alice and bob talk through an anchored call on the test relay, once the
/// call is established, the scene's harness given `prepare` first; the
/// run's report.
async fn talk_through_the_test_relay(name: &str, prepare: impl FnOnce(&Harness)) -> RunReport {
    let anchored = Anchored::on_network(
        name,
        8,
        keeping_one_toward_bob,
        |anchor| Arc::new(anchor),
        |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port),
    )
    .await;
    prepare(&anchored.scene.h);
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    anchored.exchange(&alice, &bob).await;
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await
}

/// The relay keeps one of alice's packets toward bob: the run fails on
/// rule 11, charged to the relay.
#[tokio::test(start_paused = true)]
async fn a_relay_that_keeps_an_owed_packet_fails_the_run_charged_to_the_relay() {
    let failed = expect_failure(async {
        talk_through_the_test_relay("anchored-kept-packet", |_| {}).await;
    })
    .await;
    let head = "red because media rule media-pass-through fired (charged to relay)";
    assert!(failed.digest().starts_with(head), "{}", failed.panic);
    assert!(failed.panic.contains("not-forwarded: reached 203.0.113.1:30000"), "{}", failed.panic);
}

/// A waiver on the relay covers what it kept, and the gap its copies
/// show for it; the report keeps the finding.
#[tokio::test(start_paused = true)]
async fn a_waiver_on_the_relay_covers_the_packet_it_kept() {
    let report = talk_through_the_test_relay("anchored-kept-packet-waived", |h| {
        h.waive(
            WaiverScope::rule("media-pass-through", "the test relay keeps one").on_party("relay"),
        );
        h.waive(WaiverScope::rule("media-sequence", "its copies skip it").on_party("relay"));
    })
    .await;
    let kept: Vec<(&str, u64)> = report
        .media_findings()
        .iter()
        .filter(|f| f.kind.name() == "not-forwarded")
        .map(|f| (f.rule().token(), f.count))
        .collect();
    assert_eq!(kept, [("media-pass-through", 1)]);
}
