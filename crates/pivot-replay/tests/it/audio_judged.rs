//! `pivot-replay batch` in shape mode, the media judged by audio: alice
//! calls bob through a B2BUA on real loopback UDP that anchors the call on
//! a media relay, and between the relay and bob stands a system that
//! re-originates alice's RTP (its own SSRC, sequence numbers and
//! timestamps, a frame it drops closing its gap) and passes bob's through
//! untouched. Judged by packets, alice's stream is lost; judged by audio it
//! is heard whole, a frame dropped is 20 ms lost, and a start swallowed past
//! 500 ms fails the cell. On a relay that leaves RTP untouched both models
//! give the same figures and telephone events. Each audio-judged lane states a playout depth of
//! its own, under which the real clock's jitter on loopback stays.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, Open, Probe,
    Unreachable,
};
use b2bua_harness::B2buaSut;
use layer_harness::TransportKind;
use loopback_ports::Kind;
use media_anchor::RelayAnchor;
use media_relay_core::RelayConfig;
use rtp_wire::{RtpHeader, RtpPacket, Seq, Ssrc, Timestamp};
use scenario_harness::Harness;
use sip_clock::Clock;
use sip_net::{RealSignalingNetwork, SignalingNetwork};
use tokio::net::UdpSocket;

use crate::plain_batch::{answers, fixture, metrics_of, scratch};
use crate::shape_media::{batch, media, with_events, Cell};

const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 5));

/// Where the system that re-originates stands: an address apart from the
/// relay's, which refuses a far address on its own.
const SYSTEM_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 6));

/// The relay of the `n`-th run of [`RUNS`] holds 8 pairs from
/// `31_200 + 16 * n`, apart from every other test file's relays.
const RELAY_FIRST_PORT: u16 = 31_200;
const RUNS: [&str; 4] = ["re-originated", "dropped", "swallowed", "untouched"];

const CELL: &str = "alice-calls-bob-with-media";

/// What the system does to alice's audio frames on their way to bob.
#[derive(Debug, Clone, Copy, Default)]
struct Alters {
    /// The frame, counted from 0 as it arrives, that it drops, closing its
    /// gap.
    dropped: Option<u32>,
    /// How many frames, from the first, it does not send on.
    swallowed: u32,
}

/// The system's state for alice's stream: its own numbering and what it
/// has seen.
struct Reoriginator {
    alters: Alters,
    arrived: u32,
    sent: u16,
}

impl Reoriginator {
    /// The packet it sends bob for `datagram` arriving now, its own SSRC,
    /// sequence number and timestamp, a gap closed; none for a frame it
    /// drops or swallows, or what is no G.711 audio.
    fn next(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let rtp = RtpPacket::parse(datagram).ok()?;
        if ![0, 8].contains(&rtp.payload_type().get()) {
            return None;
        }
        let nth = self.arrived;
        self.arrived += 1;
        if self.alters.dropped == Some(nth) || nth < self.alters.swallowed {
            return None;
        }
        let header = RtpHeader {
            marker: self.sent == 0,
            payload_type: rtp.payload_type(),
            seq: Seq::new(7000u16.wrapping_add(self.sent)),
            timestamp: Timestamp::new(1_000_000 + 160 * u32::from(self.sent)),
            ssrc: Ssrc::new(0x5eed_0b0b),
            csrcs: &[],
            extension: None,
            padding: 0,
        };
        self.sent += 1;
        let mut bytes = vec![0u8; 12 + rtp.payload().len()];
        let len = header.write(rtp.payload(), &mut bytes).ok()?;
        bytes.truncate(len);
        Some(bytes)
    }
}

/// Each session the system stands in: the relay's callee side, and bob's
/// address once the relay is told it.
type Sessions = Arc<Mutex<BTreeMap<String, (SocketAddr, Option<SocketAddr>)>>>;

/// [`RelayAnchor`] with the system between its callee side and bob: bob is
/// granted the system's address, and the relay's callee side is told the
/// system's address as bob's.
struct Interposed {
    anchor: RelayAnchor,
    system: SocketAddr,
    sessions: Sessions,
}

#[async_trait]
impl AnchorPort for Interposed {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        let grant = self.anchor.open(open).await?;
        self.sessions.lock().unwrap().insert(open.session.clone(), (grant.callee, None));
        Ok(AnchorGrant { caller: grant.caller, callee: self.system })
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        match command {
            AnchorCommand::Far(far) if far.side == AnchorSideId::Callee => {
                if let Some(session) = self.sessions.lock().unwrap().get_mut(&far.session) {
                    session.1 = Some(far.rtp);
                }
                let mut toward_system = far.clone();
                toward_system.rtp = self.system;
                toward_system.rtcp = None;
                self.anchor.send(&AnchorCommand::Far(toward_system)).await
            }
            _ => self.anchor.send(command).await,
        }
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }
}

/// The system's loop on `socket`, for each of `sessions`: what bob sends
/// goes to the relay's side untouched, what the relay's side sends bob is
/// re-originated.
async fn system(socket: UdpSocket, alters: Alters, sessions: Sessions) {
    let mut states: BTreeMap<SocketAddr, Reoriginator> = BTreeMap::new();
    let mut buf = [0u8; 2048];
    while let Ok((len, from)) = socket.recv_from(&mut buf).await {
        let known: Vec<(SocketAddr, Option<SocketAddr>)> =
            sessions.lock().unwrap().values().copied().collect();
        let datagram = &buf[..len];
        if let Some((relay, _)) = known.iter().find(|(_, bob)| *bob == Some(from)) {
            let _ = socket.send_to(datagram, relay).await;
        } else if let Some((_, Some(bob))) = known.iter().find(|(relay, _)| *relay == from) {
            let state = states.entry(from).or_insert(Reoriginator { alters, arrived: 0, sent: 0 });
            if let Some(out) = state.next(datagram) {
                let _ = socket.send_to(&out, bob).await;
            }
        }
    }
}

/// A batch of `cells` against a B2BUA anchoring each call on a relay, the
/// system altering alice's audio by `alters` between the relay and bob,
/// or none there where `alters` is `None`: each cell line and bundle.
fn anchored(
    run: &str,
    alters: Option<Alters>,
    cells: &[Cell],
) -> (Vec<serde_json::Value>, Vec<PathBuf>) {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let nth = RUNS.iter().position(|named| *named == run).expect("a run RUNS names");
    let net: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    let h = Harness::with_network_and_clock(
        "audio-judged",
        net.clone(),
        Clock::system(),
        TransportKind::Live,
        Duration::from_secs(5),
    );
    let first_port = RELAY_FIRST_PORT + 16 * u16::try_from(nth).expect("a few runs");
    let config = RelayConfig::new(RELAY_IP, first_port, 8, Duration::from_secs(30))
        .expect("a relay configuration");
    let (relay, _notices) = rt.block_on(async { media_relay::spawn(net, config) });
    let anchor = RelayAnchor::new(relay, RELAY_IP, "audio");
    let port: Arc<dyn AnchorPort> = match alters {
        None => Arc::new(anchor),
        Some(alters) => {
            let socket = rt
                .block_on(UdpSocket::bind(SocketAddr::new(SYSTEM_IP, 0)))
                .expect("the system's socket");
            let system_addr = socket.local_addr().expect("its address");
            let sessions = Sessions::default();
            rt.spawn(system(socket, alters, sessions.clone()));
            Arc::new(Interposed { anchor, system: system_addr, sessions })
        }
    };
    let ingress = loopback_ports::free_addresses(&[Kind::Udp]).expect("a free address")[0];
    let b2bua = rt.block_on(B2buaSut::route_api_call("127.0.0.1", 9).anchor(port).start(
        &h,
        "b2bua",
        &ingress.to_string(),
    ));
    let metrics = {
        let metrics = b2bua.metrics().clone();
        metrics_of(Arc::new(move || metrics.prometheus_text()))
    };
    let dir = scratch(&format!("audio-{run}"));
    let (lines, bundles) = rt.block_on(async {
        tokio::task::spawn_blocking({
            let (dir, addr, cells) = (dir.clone(), b2bua.addr, cells.to_vec());
            move || batch(&dir, addr, metrics, &cells, None)
        })
        .await
        .expect("the batch ran")
    });
    rt.block_on(b2bua_harness::settle_until(|| b2bua.is_reaped()));
    b2bua.assert_fully_reaped();
    drop(h);
    (lines, bundles)
}

/// A lane in shape mode judged by packets.
fn by_packets() -> Cell {
    (fixture(CELL), serde_json::json!({ "sdp": "rewrite", "media": "shape" }))
}

/// A lane in shape mode judged by audio, through a 200 ms playout buffer.
fn by_audio() -> Cell {
    let lane = serde_json::json!({
        "sdp": "rewrite", "media": "shape", "media_judged_by": "audio", "playout_depth_ms": 200
    });
    (fixture(CELL), lane)
}

/// Alice's stream's cut, loss and longest run lost, in ms, and its
/// listener, off the bundle at `out`.
fn alice(out: &std::path::Path) -> (u64, u64, u64, String) {
    let media = media(out);
    let s = &media["figures"]["streams"][0];
    assert_eq!(s["from_leg"], "A", "{media:#}");
    let ms = |field: &str| s[field].as_u64().unwrap_or(0);
    let to = s["to_leg"].as_str().unwrap_or("-").to_string();
    (ms("cut_ms"), ms("lost_ms"), ms("longest_lost_ms"), to)
}

/// The `media-lost` failures of the bundle at `out`: each stream and
/// whether at its start.
fn lost(out: &std::path::Path) -> Vec<(u64, bool)> {
    let text = std::fs::read_to_string(out.join("verdict.json")).expect("the verdict");
    let verdict: serde_json::Value = serde_json::from_str(&text).expect("it reads");
    let failures = verdict["failures"].as_array().cloned().unwrap_or_default();
    failures
        .iter()
        .filter(|f| f["failure"] == "media-lost")
        .map(|f| (f["stream"].as_u64().unwrap(), f["at_start"] == true))
        .collect()
}

#[test]
fn a_system_that_re_originates_rtp_loses_the_stream_by_packets_and_passes_by_audio() {
    let (cells, bundles) =
        anchored("re-originated", Some(Alters::default()), &[by_packets(), by_audio()]);
    assert_eq!(cells[0]["exit"], 1, "{cells:?}");
    assert_eq!(lost(&bundles[0]), [(0, true)], "alice's stream, numbered anew, is lost");
    assert!(media(&bundles[0]).get("judged_by").is_none());
    assert_eq!(cells[1]["exit"], 0, "{cells:?}");
    assert_eq!(alice(&bundles[1]), (0, 0, 0, "B".into()));
    let media = media(&bundles[1]);
    assert_eq!((&media["judged_by"], &media["playout_depth_ms"]), (&"audio".into(), &200.into()));
    let alice = &media["figures"]["streams"][0];
    let (sent, played) = (&alice["first_sent_ms"], &alice["first_heard_ms"]);
    let delay = played.as_u64().unwrap() - sent.as_u64().unwrap();
    assert!((195..300).contains(&delay), "one depth after it was sent, to the ms: {alice}");
    let lines = answers(&bundles[1]);
    assert!(lines.contains(&("media".into(), "pass".into())), "{lines:?}");
}

#[test]
fn a_frame_the_system_drops_closing_its_gap_is_twenty_ms_lost_in_the_normal_band() {
    let alters = Alters { dropped: Some(12), ..Alters::default() };
    let (cells, bundles) = anchored("dropped", Some(alters), &[by_audio()]);
    assert_eq!(cells[0]["exit"], 0, "{cells:?}");
    assert_eq!(alice(&bundles[0]), (0, 20, 20, "B".into()));
    assert_eq!(media(&bundles[0])["figures"]["streams"][0]["lost"], "normal");
}

#[test]
fn a_start_the_system_swallows_past_500_ms_fails_the_cell_at_the_start() {
    let alters = Alters { swallowed: 27, ..Alters::default() };
    let (cells, bundles) = anchored("swallowed", Some(alters), &[by_audio()]);
    assert_eq!(cells[0]["exit"], 1, "{cells:?}");
    assert_eq!(lost(&bundles[0]), [(0, true)]);
    assert_eq!(alice(&bundles[0]), (540, 0, 0, "B".into()));
}

#[test]
fn on_a_relay_that_leaves_rtp_untouched_both_models_give_the_same_figures_and_events() {
    let events = with_events("audio-events");
    let cells =
        [by_packets(), by_audio(), (events.clone(), by_packets().1), (events, by_audio().1)];
    let (lines, bundles) = anchored("untouched", None, &cells);
    let exits: Vec<Option<u64>> = lines.iter().map(|line| line["exit"].as_u64()).collect();
    assert_eq!(exits, [Some(0); 4], "{lines:?}");
    let figures = |out: &std::path::Path| -> Vec<(u64, u64, u64, String, serde_json::Value)> {
        let media = media(out);
        let streams = media["figures"]["streams"].as_array().cloned().unwrap_or_default();
        streams
            .iter()
            .map(|s| {
                let ms = |field: &str| s[field].as_u64().unwrap_or(0);
                let to = s["to_leg"].as_str().unwrap_or("-").to_string();
                let mut events = s["events"].clone();
                for event in events.as_array_mut().into_iter().flatten() {
                    event.as_object_mut().map(|e| e.remove("after_due_ms"));
                }
                (ms("cut_ms"), ms("lost_ms"), ms("longest_lost_ms"), to, events)
            })
            .collect()
    };
    let (packets, audio) = (figures(&bundles[0]), figures(&bundles[1]));
    assert_eq!(packets.len(), 2, "{packets:?}");
    assert_eq!(packets, audio);
    let (packets, audio) = (figures(&bundles[2]), figures(&bundles[3]));
    let heard =
        |event: &serde_json::Value| (event["packets"].clone(), event["heard_packets"].clone());
    assert!(packets.iter().all(|s| s.4[0]["packets"].as_u64().unwrap_or(0) > 0), "{packets:?}");
    assert!(packets.iter().all(|s| heard(&s.4[0]).0 == heard(&s.4[0]).1), "{packets:?}");
    assert_eq!(packets, audio);
    let legs = |out: &std::path::Path| media(out)["figures"]["legs"].clone();
    assert_eq!(legs(&bundles[2])[0]["heard_events"], legs(&bundles[3])[0]["heard_events"]);
    assert_eq!(
        legs(&bundles[3])[0]["heard_events"],
        serde_json::json!([{"digit": 1, "ended": true}])
    );
}
