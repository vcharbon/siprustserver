//! The listener judgement over a path that alters what it relays: a test
//! relay that sends some of bob's packets to alice twice and loses as many
//! others, or replaces the payload of some with silence. Alice's figure
//! counts each frame she took once, and the windows she heard silent.

use std::net::SocketAddr;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua_harness::B2buaSut;
use media_harness::player::PTIME;
use media_relay_core::Side;
use scenario_harness::{Harness, ListenerQuality, WaiverScope};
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
/// datagrams toward alice as `alter` says, judged with thresholds wide
/// enough that the run passes whatever the figure, the relay's alterations
/// waived as `waive` says; alice's figure, and the packets of bob the relay
/// dropped before his side was stated.
async fn alice_through(name: &str, alter: Alter, waive: impl FnOnce(&Harness)) -> (String, u32) {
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
    h.listener_quality(ListenerQuality {
        fails_past: Duration::from_secs(60),
        start_window: Duration::from_secs(60),
        ratio_fails_past: 1000,
        ..ListenerQuality::DEFAULT
    });
    waive(h);
    let mut dialog = anchored.call().establish().await;
    let session = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    let not_stated = session.side(Side::B).unwrap().counters.dropped_not_stated;
    anchored.scene.h.advance(Duration::from_secs(10)).await;
    anchored.scene.hangup(&mut dialog).await;
    let report = anchored.finish().await;
    let listened = report.rfc_findings().iter().filter(|f| f.rule.starts_with("listener-"));
    let alice = listened.clone().find(|f| f.lane == "alice-media");
    let alice = alice.unwrap_or_else(|| panic!("{:?}", listened.collect::<Vec<_>>()));
    (alice.detail.clone(), u32::try_from(not_stated).unwrap())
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
/// bob's side was stated.
#[tokio::test(start_paused = true)]
async fn windows_a_path_silences_are_charged_as_heard_silent() {
    let (alice, not_stated) =
        alice_through("anchored-silenced-windows", silencing(100..140), |h| {
            h.waive(
                WaiverScope::rule("media-pass-through", "the test relay silences 40 payloads")
                    .on_party("relay"),
            );
        })
        .await;
    let never = (PTIME * not_stated).as_millis();
    let figure = format!("({never} ms never heard, 800 ms heard silent or unclear)");
    assert!(alice.contains(&figure), "{alice}");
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
    let never = (PTIME * (5 + not_stated)).as_millis();
    assert!(alice.contains(&format!("({never} ms never heard, 0 ms heard silent")), "{alice}");
}
