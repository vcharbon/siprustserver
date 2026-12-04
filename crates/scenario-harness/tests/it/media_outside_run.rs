//! A run whose media goes outside the recording (`Harness::media_outside`),
//! as a relay in another process takes it: each player and each agent's
//! media binds on the recording's outside view, so what it exchanges with a
//! party no bind of the run holds is on the media plane and none of it SIP,
//! and an agent's media binds on a clock that is not paused. The fabric is
//! the simulated one, the relay a bare bind on it; the binds on a clock that
//! is not paused run under the wall clock.

use std::sync::Arc;
use std::time::Duration;

use layer_harness::TransportKind;
use rtp_trace::Fate;
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

/// Carol's media and the relay outside the run (RFC 5737).
const CAROL: &str = "192.0.2.30:49170";
const RELAY: &str = "192.0.2.40:49170";

fn rtp(seq: u16) -> Vec<u8> {
    let header = RtpHeader {
        marker: seq == 0,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(160 * u32::from(seq)),
        ssrc: Ssrc::new(0x0c0a_0001),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = [0u8; 256];
    let len = header.write(&[0xd5; 160], &mut buf).unwrap();
    buf[..len].to_vec()
}

/// A run on the simulated fabric `fabric` under the wall clock.
fn wall_clock_run(name: &str, fabric: Arc<SimulatedSignalingNetwork>) -> Harness {
    Harness::with_network_and_clock(
        name,
        fabric,
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(1),
    )
}

#[tokio::test(start_paused = true)]
async fn a_player_of_an_outside_run_records_what_it_exchanges_with_a_relay_outside_it() {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let h = Harness::with_network_and_clock(
        "media-outside-player",
        fabric.clone(),
        Clock::test_at(0),
        TransportKind::Fake,
        Duration::from_secs(1),
    );
    h.media_outside();
    let relay = fabric.bind_udp(BindUdpOpts::new(RELAY.parse().unwrap(), 16)).await.unwrap();
    let carol = h.media_player("carol", CAROL).await;
    carol.send(&rtp(0), relay.local_addr()).await;
    let taken = relay.recv().await.unwrap();
    assert_eq!(taken.src, carol.local_addr());
    relay.send_to(&rtp(1), carol.local_addr()).await.unwrap();
    h.advance(Duration::from_millis(10)).await;
    assert_eq!(carol.packets_heard(), 1, "carol hears the relay");
    assert!(h.wire_entries().is_empty(), "no SIP: {:?}", h.wire_entries().len());
    drop(carol);
    let report = h.finish().await;
    let records = report.media().records();
    assert_eq!(records.len(), 2, "{records:?}");
    let (sent, taken) = (&records[0], &records[1]);
    assert_eq!((sent.from, sent.to), (CAROL.parse().unwrap(), relay.local_addr()));
    assert_eq!(sent.fate, Fate::InFlight, "the relay outside the run takes it unrecorded");
    assert_eq!((taken.from, taken.to), (relay.local_addr(), CAROL.parse().unwrap()));
    assert!(matches!(taken.fate, Fate::Delivered { .. }), "{:?}", taken.fate);
}

#[tokio::test]
async fn an_agents_media_binds_on_the_wall_clock_when_the_run_goes_outside() {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let h = wall_clock_run("media-outside-agent", fabric);
    h.media_outside();
    let alice = h.agent("alice", "192.0.2.10:5060").await;
    let at = alice.media().bind().await;
    assert_eq!(at, "192.0.2.10:16384".parse().unwrap());
    h.finish().await;
}

#[tokio::test]
#[should_panic(expected = "binds media on a clock that is not paused")]
async fn an_agents_media_inside_the_recording_is_refused_on_the_wall_clock() {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let h = wall_clock_run("media-inside-wall-clock", fabric);
    let alice = h.agent("alice", "192.0.2.10:5060").await;
    alice.media().bind().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "only before its first media bind")]
async fn a_run_goes_outside_only_before_its_first_media_bind() {
    let h = Harness::new("media-outside-late");
    let _carol = h.media_player("carol", CAROL).await;
    h.media_outside();
}
