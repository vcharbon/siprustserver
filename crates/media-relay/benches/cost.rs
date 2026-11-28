//! The cost of media on the paused clock: CPU seconds per simulated second of
//! N relayed sessions, each with one party per side sending 50 PCMU packets
//! a second (Bob's clip 10 frames shorter than Alice's), on a
//! `scenario_harness::Harness`'s recorded fabric and on the
//! plain simulated one. One row per case; the run phase is the media itself,
//! the end phase stopping it and, on the recorded fabric, reading the run's
//! media trace and `Harness::finish` (its RFC audit and layer close over the
//! whole recording). The recorded column counts the SIP plane's events and
//! the media plane's records, one per packet. CPU time is the
//! process's, read in 10 ms ticks, so a row under 0.01 CPU s reads as 0.
//! Each case asserts that each party heard every packet the other party sent, that the relay
//! counted every one forwarded with no send refused, and that the layer audit
//! holds.
//!
//! Run: `cargo bench -p media-relay --bench cost --profile dev`, the profile
//! the tests build with.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use media_harness::{reference_clip, ClipName, SendLedger};
use media_relay::RelayHandle;
use media_relay_core::{FarAddress, RelayConfig, Release, SessionId, Side};
use scenario_harness::{Harness, MediaElement};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use media_harness::player::{Player, PlayerConfig, FRAME_SAMPLES, PTIME};

const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const FIRST_PORT: u16 = 30000;
const INACTIVITY: Duration = Duration::from_secs(30);
const HOP: Duration = Duration::from_millis(100);
const CLOCK_TICKS_PER_SECOND: f64 = 100.0;
/// Bob's clip is this many frames shorter than Alice's, so a relay that sent
/// a party's own media back to it would hear the wrong count.
const BOB_FRAMES_SHORTER: u32 = 10;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fabric {
    Recorded,
    Plain,
}

/// The cases: fabric, sessions, simulated seconds.
const CASES: [(Fabric, u8, u64); 8] = [
    (Fabric::Recorded, 1, 10),
    (Fabric::Recorded, 1, 30),
    (Fabric::Recorded, 10, 10),
    (Fabric::Recorded, 50, 10),
    (Fabric::Plain, 1, 10),
    (Fabric::Plain, 1, 30),
    (Fabric::Plain, 10, 10),
    (Fabric::Plain, 50, 10),
];

/// The process's user and system CPU time, from `/proc/self/stat`.
fn cpu_seconds() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let after_name = &stat[stat.rfind(')').unwrap() + 2..];
    let fields: Vec<&str> = after_name.split(' ').collect();
    let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    ticks as f64 / CLOCK_TICKS_PER_SECOND
}

fn alice(i: u8) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10 + i), 49170))
}

fn bob(i: u8) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10 + i), 5004))
}

/// A clip `length` long: the reference voice, repeated.
fn speech(clip: ClipName, length: Duration) -> Vec<i16> {
    let one = reference_clip(clip);
    let frames = (length.as_millis() / PTIME.as_millis()) as usize;
    one.iter().copied().cycle().take(frames * FRAME_SAMPLES).collect()
}

async fn bind(
    net: &Arc<dyn SignalingNetwork>,
    h: Option<&Harness>,
    name: String,
    addr: SocketAddr,
) -> Player {
    let endpoint: Box<dyn UdpEndpoint> = match h {
        Some(h) => h.bind_media_peer(name, &addr.to_string()).await.0,
        None => net.bind_udp(BindUdpOpts::new(addr, 1024)).await.unwrap(),
    };
    Player::new(endpoint, PlayerConfig::for_address(addr)).unwrap()
}

async fn session(
    relay: &RelayHandle,
    element: Option<&MediaElement>,
    id: SessionId,
    alice: SocketAddr,
    bob: SocketAddr,
) -> (u16, u16) {
    let a = relay.allocate(id, Side::A).await.unwrap();
    let b = relay.allocate(id, Side::B).await.unwrap();
    if let Some(element) = element {
        let at = |port| SocketAddr::new(RELAY_IP, port);
        element.pair(at(a.rtp), at(b.rtp));
        element.pair(at(a.rtcp), at(b.rtcp));
    }
    relay.expect_far(id, Side::A, FarAddress::new(alice)).await.unwrap();
    relay.expect_far(id, Side::B, FarAddress::new(bob)).await.unwrap();
    (a.rtp, b.rtp)
}

/// The packets the relay sent to both parties of the released session.
fn forwarded(release: Release) -> u64 {
    let Release::Released(report) = release else {
        panic!("every session is held until released");
    };
    [report.a, report.b].into_iter().flatten().map(|side| side.counters.sent.packets).sum()
}

async fn run(fabric: Fabric, sessions: u8, length: Duration) -> String {
    let h = (fabric == Fabric::Recorded).then(|| Harness::new(format!("relay-cost-{sessions}")));
    let element = h.as_ref().map(|h| h.media_element("relay"));
    let net: Arc<dyn SignalingNetwork> = match &element {
        Some(element) => element.network(),
        None => Arc::new(SimulatedSignalingNetwork::new(HOP.as_millis() as u64)),
    };
    let config =
        RelayConfig::new(RELAY_IP, FIRST_PORT, u16::from(sessions) * 2, INACTIVITY).unwrap();
    let (relay, _notices) = media_relay::spawn(net.clone(), config);
    let mut talkers = Vec::new();
    let sends = SendLedger::default();
    for i in 0..sessions {
        let a = bind(&net, h.as_ref(), format!("alice{i}"), alice(i)).await;
        let b = bind(&net, h.as_ref(), format!("bob{i}"), bob(i)).await;
        sends.watch(&format!("alice{i}"), &a);
        sends.watch(&format!("bob{i}"), &b);
        let ports =
            session(&relay, element.as_ref(), SessionId(u64::from(i)), alice(i), bob(i)).await;
        talkers.push((a, b, ports));
    }
    let alice_pcm = speech(ClipName::Alice, length);
    let bob_pcm = speech(ClipName::Bob, length - PTIME * BOB_FRAMES_SHORTER);

    let started = (cpu_seconds(), std::time::Instant::now());
    let mut plays = Vec::new();
    for (a, b, (a_port, b_port)) in &talkers {
        let alice_play = a.say(alice_pcm.clone(), SocketAddr::new(RELAY_IP, *a_port));
        let bob_play = b.say(bob_pcm.clone(), SocketAddr::new(RELAY_IP, *b_port));
        plays.push((alice_play, bob_play));
    }
    sip_clock::testkit::advance_settled(length).await;
    let mut sent = Vec::new();
    for (alice_play, bob_play) in plays {
        sent.push((alice_play.await.unwrap().packets, bob_play.await.unwrap().packets));
    }
    sip_clock::testkit::advance_settled(HOP * 2).await;
    let ran = (cpu_seconds(), std::time::Instant::now());

    for ((a, b, _), (alice_sent, bob_sent)) in talkers.into_iter().zip(&sent) {
        assert_ne!(alice_sent, bob_sent, "the clips differ in length");
        assert_eq!(a.stop().await.packets, *bob_sent, "Alice hears every packet Bob sent");
        assert_eq!(b.stop().await.packets, *alice_sent, "Bob hears every packet Alice sent");
    }
    let packets: u64 = sent.iter().map(|(alice_sent, bob_sent)| alice_sent + bob_sent).sum();
    assert_eq!(relay.status().await.unwrap().send_errors, 0, "no send is refused");
    sends.check();
    let mut relayed = 0;
    for i in 0..sessions {
        relayed += forwarded(relay.release(SessionId(u64::from(i))).await.unwrap());
    }
    assert_eq!(relayed, packets, "the relay counts every packet it forwards");
    relay.close().await.unwrap();
    let events = match h {
        Some(h) => {
            let sip = h.recording().channel().snapshot().len();
            let media = h.recording().media().records().len();
            let audit = h.finish().await.audit;
            assert!(audit.is_ok(), "layer audit: {audit:?}");
            format!("{sip} / {media}")
        }
        None => "-".to_string(),
    };
    let ended = (cpu_seconds(), std::time::Instant::now());

    let run_cpu = ran.0 - started.0;
    let label = if fabric == Fabric::Recorded { "recorded" } else { "plain" };
    format!(
        "| {label} | {sessions} | {} | {packets} | {events} | {run_cpu:.2} | {:.4} | {:.2} | {:.2} | {:.2} |",
        length.as_secs(),
        run_cpu / length.as_secs_f64(),
        ended.0 - ran.0,
        (ran.1 - started.1).as_secs_f64(),
        (ended.1 - ran.1).as_secs_f64(),
    )
}

fn main() {
    println!("| fabric | sessions | sim s | packets sent | SIP events / media records | run CPU s | CPU s per sim s | end CPU s | run wall s | end wall s |");
    println!("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |");
    for (fabric, sessions, seconds) in CASES {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        println!("{}", runtime.block_on(run(fabric, sessions, Duration::from_secs(seconds))));
    }
}
