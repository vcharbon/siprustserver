//! The listener judgement over a path that alters what it relays: a test
//! relay that sends some of bob's packets to alice twice and loses as many
//! others, or replaces the payload of some with silence. Alice's figure
//! counts each frame she took once, and the windows she heard silent.

use std::net::SocketAddr;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua_harness::B2buaSut;
use media_harness::player::PTIME;
use media_relay_core::Side;
use scenario_harness::{expect_failure, Harness, ListenerQuality, RunReport, WaiverScope};
use sip_net::{
    BindError, BindUdpOpts, RecvTap, SendError, SendTap, SignalingNetwork, SocketBuffers,
    UdpEndpoint, UdpEndpointCounters, UdpPacket, UndeliveredPacket,
};

use crate::scene::{Anchored, ALICE_VOICE};

/// What the test relay sends in place of its `n`th datagram toward alice,
/// counted from zero: none, the datagram, or more.
type Alter = Arc<dyn Fn(usize, &[u8]) -> Vec<Vec<u8>> + Send + Sync>;

/// The relay's network: every datagram its ports send toward `to` is sent
/// as `alter` says.
struct Altering {
    inner: Arc<dyn SignalingNetwork>,
    to: SocketAddr,
    alter: Alter,
    sent: Arc<AtomicUsize>,
}

#[async_trait]
impl SignalingNetwork for Altering {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let inner = self.inner.bind_udp(opts).await?;
        let (to, alter, sent) = (self.to, self.alter.clone(), self.sent.clone());
        Ok(Box::new(AlteringEndpoint { inner, to, alter, sent }))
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

/// One port of the test relay: its sends toward `to` counted and altered.
struct AlteringEndpoint {
    inner: Box<dyn UdpEndpoint>,
    to: SocketAddr,
    alter: Alter,
    sent: Arc<AtomicUsize>,
}

#[async_trait]
impl UdpEndpoint for AlteringEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        if dst != self.to {
            return self.inner.send_to(buf, dst).await;
        }
        let n = self.sent.fetch_add(1, Ordering::SeqCst);
        for datagram in (self.alter)(n, buf) {
            self.inner.send_to(&datagram, dst).await?;
        }
        Ok(())
    }
    async fn close(&self) {
        self.inner.close().await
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
    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        self.inner.arrival_age(arrival_ms)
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

    fn install_unreached_tap(&self, tap: sip_net::UnreachedTap) -> bool {
        self.inner.install_unreached_tap(tap)
    }

    fn install_peer_tap(&self, tap: sip_net::PeerTap) -> bool {
        self.inner.install_peer_tap(tap)
    }
    fn close_connections(&self, which: sip_net::Closed) {
        self.inner.close_connections(which)
    }
    fn install_send_tap(&self, tap: SendTap) -> bool {
        self.inner.install_send_tap(tap)
    }
}

/// The length of an RTP header with no CSRC and no extension (RFC 3550 §5.1).
const RTP_HEADER: usize = 12;

/// A PCMU byte that decodes to silence (ITU-T G.711).
const PCMU_SILENCE: u8 = 0xff;

/// Whether `datagram` is RTP rather than RTCP (RFC 5761 §4): its second
/// octet's payload type is under 64.
fn is_rtp(datagram: &[u8]) -> bool {
    datagram.get(1).is_some_and(|b| b & 0x7f < 64)
}

/// Alice and bob talk 10 s through an anchored call whose relay sends its
/// datagrams toward alice as `alter` says, judged and measured with the
/// product's quality ([`ListenerQuality::DEFAULT`]): the alterations are
/// the test's own, of a relay whose losses the product's thresholds judge,
/// waived as `waive` says. The packets of bob the relay dropped before his
/// side was stated are written to `not_stated`; the run's report.
async fn talk_through(
    name: &str,
    alter: Alter,
    waive: impl FnOnce(&Harness),
    not_stated: &AtomicU64,
) -> RunReport {
    let to = ALICE_VOICE.parse().unwrap();
    let anchored = Anchored::on_network(
        name,
        8,
        move |recorded| Arc::new(Altering { inner: recorded, to, alter, sent: Arc::default() }),
        |anchor| Arc::new(anchor),
        |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port),
    )
    .await;
    let h = &anchored.scene.h;
    h.listener_quality(ListenerQuality::DEFAULT);
    h.measure_quality(ListenerQuality::DEFAULT);
    waive(h);
    let mut dialog = anchored.call().establish().await;
    let session = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    not_stated.store(session.side(Side::B).unwrap().counters.dropped_not_stated, Ordering::SeqCst);
    anchored.scene.h.advance(Duration::from_secs(10)).await;
    anchored.scene.hangup(&mut dialog).await;
    anchored.finish().await
}

/// [`talk_through`] for a run that passes: alice's figure, and the packets
/// of bob the relay dropped before his side was stated.
async fn alice_through(name: &str, alter: Alter, waive: impl FnOnce(&Harness)) -> (String, u64) {
    let not_stated = AtomicU64::new(0);
    let report = talk_through(name, alter, waive, &not_stated).await;
    let listened = report.rfc_findings().iter().filter(|f| f.rule.starts_with("listener-"));
    let alice = listened.clone().find(|f| f.lane == "alice-media");
    let alice = alice.unwrap_or_else(|| panic!("{:?}", listened.collect::<Vec<_>>()));
    (alice.detail.clone(), not_stated.load(Ordering::SeqCst))
}

/// The relay sends `twice` of its RTP datagrams toward alice twice and
/// none of `lost`, counted from zero.
fn duplicating(twice: Range<usize>, lost: Range<usize>) -> Alter {
    Arc::new(move |n, datagram| {
        let copies = if !is_rtp(datagram) {
            1
        } else if twice.contains(&n) {
            2
        } else if lost.contains(&n) {
            0
        } else {
            1
        };
        vec![datagram.to_vec(); copies]
    })
}

/// The relay replaces the payload of `silenced` of its RTP datagrams toward
/// alice, counted from zero, with silence.
fn silencing(silenced: Range<usize>) -> Alter {
    Arc::new(move |n, datagram| {
        let mut sent = datagram.to_vec();
        if is_rtp(datagram) && silenced.contains(&n) {
            for byte in sent.iter_mut().skip(RTP_HEADER) {
                *byte = PCMU_SILENCE;
            }
        }
        vec![sent]
    })
}

/// The relay silences 40 of bob's packets, its 100th to its 139th toward
/// alice. Each of alice's windows is the relay's 20 packets from a multiple
/// of 20, since what she heard begins with its first and it loses none:
/// the 5th and the 6th windows are silent, 800 ms heard silent or unclear,
/// and nothing more is never heard than what the relay dropped before
/// bob's side was stated. The two windows adjoin: one silence of 800 ms,
/// past the 500 ms the product accepts, which fails alice's judgement.
#[tokio::test(start_paused = true)]
async fn windows_a_path_silences_are_charged_as_heard_silent() {
    let not_stated = Arc::new(AtomicU64::new(0));
    let counted = not_stated.clone();
    let failed = expect_failure(async move {
        let waive = |h: &Harness| waive_the_relays_alterations(h, "the test relay silences 40");
        talk_through("anchored-silenced-windows", silencing(100..140), waive, &counted).await;
    })
    .await;
    let never = (PTIME * u32::try_from(not_stated.load(Ordering::SeqCst)).unwrap()).as_millis();
    let alice = alices(&failed.panic);
    let figure = format!("({never} ms never heard, 800 ms heard silent or unclear)");
    assert!(alice.contains(&figure), "{}", failed.panic);
    let longest = "longest silence 800 ms, longest silence past the 500 ms the measure accepts";
    assert!(alice.contains(longest), "{}", failed.panic);
}

/// The relay silences one window of bob's packets, its 100th to its 119th
/// toward alice, and keeps the 120th to the 125th: 400 ms heard silent and
/// 120 ms never heard adjoin, one silence of 520 ms, past the 500 ms the
/// product accepts though neither is alone.
#[tokio::test(start_paused = true)]
async fn a_window_heard_silent_and_the_loss_beside_it_are_one_silence() {
    let failed = expect_failure(async {
        let alter = silencing_then_losing(100..120, 120..126);
        let waive = |h: &Harness| waive_the_relays_alterations(h, "the test relay silences 20");
        talk_through("anchored-silenced-then-lost", alter, waive, &AtomicU64::new(0)).await;
    })
    .await;
    let longest = "longest silence 520 ms, longest silence past the 500 ms the measure accepts";
    assert!(alices(&failed.panic).contains(longest), "{}", failed.panic);
}

/// The waivers of what the test relay alters, stated `why`: its findings
/// on the payloads it changed, and the measure of what it never forwarded
/// unaltered; what alice heard stays judged.
fn waive_the_relays_alterations(h: &Harness, why: &str) {
    let altered = WaiverScope::rule("media-pass-through", why).on_party("relay");
    h.waive(altered.clone());
    h.waive(altered.of_kind("lost-in-middle"));
}

/// Alice's judgement in `panic`, from its figure on.
fn alices(panic: &str) -> &str {
    let from = panic.find("alice heard bob's clip in its call 1: ");
    from.and_then(|from| panic.get(from..)).unwrap_or_default()
}

/// The relay replaces the payload of `silenced` of its RTP datagrams
/// toward alice with silence and sends none of `lost`, counted from zero.
fn silencing_then_losing(silenced: Range<usize>, lost: Range<usize>) -> Alter {
    let silencing = silencing(silenced);
    Arc::new(move |n, datagram| {
        if is_rtp(datagram) && lost.contains(&n) {
            return Vec::new();
        }
        silencing(n, datagram)
    })
}

/// The relay sends five of bob's packets twice and loses five others:
/// alice took each of the first five once, so she never heard the 100 ms
/// lost, beside what the relay dropped before bob's side was stated. The
/// copies sent twice are waived; the five lost enter the measure, which
/// passes them, and the gap they leave on the copies is a loss.
#[tokio::test(start_paused = true)]
async fn duplicates_on_the_path_do_not_offset_what_the_path_lost() {
    let (alice, not_stated) =
        alice_through("anchored-duplicates-and-losses", duplicating(100..105, 200..205), |h| {
            let twice = WaiverScope::rule("media-pass-through", "the test relay sends five twice");
            h.waive(twice.on_party("relay").of_kind("invented"));
            let repeated = WaiverScope::rule("media-sequence", "its copies repeat five");
            h.waive(repeated.on_party("relay").of_kind("duplicate"));
        })
        .await;
    let never = (PTIME * (5 + u32::try_from(not_stated).unwrap())).as_millis();
    assert!(alice.contains(&format!("({never} ms never heard, 0 ms heard silent")), "{alice}");
}
