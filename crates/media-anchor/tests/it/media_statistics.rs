//! What the relay counted of each party's media, as the port answers a release
//! and as the B2BUA writes it in the call's media record.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{
    AnchorCommand, AnchorPort, AnchorSideId, Answer, Direction, Dropped, Far, JitterMicros,
    MediaProfile, MediaRecord, Numbers, Open, Release, RtpStatistics, SessionReport, SideMedia,
    SideReport, SideStatistics, SourceStatistics, StreamStatistics, Tally, DEFAULT_RECORD_BOUND,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::CdrEventType;
use media_anchor::RelayAnchor;
use media_harness::{reference_clip, ClipName};
use media_relay_core::RelayConfig;
use scenario_harness::{callflow, WaiverScope};
use sip_clock::{testkit::advance_settled, Clock};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::hold::{reoffer, HELD, HOLD};
use crate::media_record::Kept;
use crate::scene::{
    Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, FIRST_PORT, HOP, OFFER, PAIR, RELAY_IP, SIDE_A,
    SIDE_B,
};

const CALL: &str = "w0|call-1@192.0.2.10|tag";
const MALLORY: &str = "192.0.2.66:40000";
const EPOCH_MS: i64 = 1_700_000_000_000;
const PTIME: Duration = Duration::from_millis(20);

/// An RTP packet of `payload_type`, numbered `seq`, of 20 ms at 8 kHz each.
fn rtp(payload_type: u8, seq: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, payload_type];
    packet.extend(seq.to_be_bytes());
    packet.extend((160 * u32::from(seq)).to_be_bytes());
    packet.extend(ssrc.to_be_bytes());
    packet.resize(172, 0xd5);
    packet
}

/// A relay of one port pair a side, the port on it and the parties' network.
struct Scene {
    net: Arc<SimulatedSignalingNetwork>,
    port: RelayAnchor,
    sides: [SocketAddr; 2],
}

impl Scene {
    /// The session [`CALL`] between [`ALICE_MEDIA`] and [`BOB_MEDIA`], its relay
    /// 7 s old and its port's clock at [`EPOCH_MS`].
    async fn new() -> Self {
        Self::driving(|port| port.on_clock(Clock::test_at(EPOCH_MS))).await
    }

    /// That session, its relay driven through what `of` makes of its port.
    async fn driving(of: impl FnOnce(RelayAnchor) -> RelayAnchor) -> Self {
        let net = Arc::new(SimulatedSignalingNetwork::new(1));
        let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 8, Duration::from_secs(30)).unwrap();
        let (relay, _notices) = media_relay::spawn(net.clone(), config);
        advance_settled(Duration::from_secs(7)).await;
        let port = of(RelayAnchor::new(relay, PAIR));
        let grant = port.open(&Open::new(CALL, PAIR)).await.unwrap();
        let parties = [(AnchorSideId::Caller, ALICE_MEDIA), (AnchorSideId::Callee, BOB_MEDIA)];
        for (side, at) in parties {
            let far = Far::new(CALL, side, at.parse().unwrap(), None, Direction::SendRecv);
            assert_eq!(port.send(&AnchorCommand::Far(far)).await, Ok(Answer::Taken));
        }
        Self { net, port, sides: [grant.caller, grant.callee] }
    }

    async fn party(&self, at: &str) -> Box<dyn UdpEndpoint> {
        self.net.bind_udp(BindUdpOpts::new(at.parse().unwrap(), 64)).await.unwrap()
    }

    async fn released(&self) -> SessionReport {
        let release = AnchorCommand::Release(Release::new(CALL));
        let Ok(Answer::Released(report)) = self.port.send(&release).await else {
            panic!("the session is held")
        };
        report
    }
}

/// The figures of `side`, each `None` but those of the side's RTP in all.
fn statistics(side: &Option<SideReport>) -> &SideStatistics {
    side.as_ref().unwrap().statistics.as_ref().unwrap()
}

/// A port on no clock counts all the same, and tells no instant it cannot place.
#[tokio::test(start_paused = true)]
async fn a_port_on_no_clock_leaves_the_instants_out() {
    let scene = Scene::driving(|port| port).await;
    let alice = scene.party(ALICE_MEDIA).await;
    alice.send_to(&rtp(0, 1, 77), scene.sides[0]).await.unwrap();
    advance_settled(PTIME).await;
    let report = scene.released().await;
    let all = &statistics(&report.caller).rtp.as_ref().unwrap().all;
    assert_eq!((all.packets, all.first_at, all.last_at), (1, None, None));
}

/// Alice sends 1, 2, 2, 5 and 4 at 20 ms, the last in A-law, a report among them,
/// and Mallory one at her port. Each packet crosses in 1 ms.
#[tokio::test(start_paused = true)]
async fn a_release_answers_every_figure_of_each_side_its_instants_on_the_ports_clock() {
    let scene = Scene::new().await;
    let [to_a, _] = scene.sides;
    let (alice, _bob) = (scene.party(ALICE_MEDIA).await, scene.party(BOB_MEDIA).await);
    let mallory = scene.party(MALLORY).await;
    advance_settled(Duration::from_secs(1)).await;
    for (payload_type, seq) in [(0, 1), (0, 2), (0, 2), (0, 5), (8, 4)] {
        alice.send_to(&rtp(payload_type, seq, 77), to_a).await.unwrap();
        advance_settled(PTIME).await;
    }
    alice.send_to(&[0x80, 201, 0, 1, 0, 0, 0, 77], to_a).await.unwrap();
    mallory.send_to(&rtp(0, 1, 78), to_a).await.unwrap();
    advance_settled(PTIME).await;

    let report = scene.released().await;
    let caller = report.caller.clone().unwrap();
    let taken = Tally { packets: 6, bytes: 5 * 172 + 8 };
    assert_eq!((caller.received, caller.sent), (taken, Tally::default()));
    let numbers = Numbers {
        expected: 5,
        lost: 1,
        duplicated: 1,
        out_of_order: 1,
        restarts: 0,
        gaps_forgiven: 0,
    };
    let stream = StreamStatistics {
        packets: 5,
        numbers: Some(numbers),
        first_at: Some(EPOCH_MS + 1_001),
        last_at: Some(EPOCH_MS + 1_081),
        jitter_us: Some(JitterMicros { mean: 1_640, highest: 3_671 }),
        payload_types: Some(vec![0, 8]),
    };
    let source = SourceStatistics { ssrc: 77, stream: stream.clone() };
    let report_sent = Tally { packets: 1, bytes: 8 };
    let of_alice = SideStatistics {
        received_rtcp: Some(report_sent),
        sent_rtcp: Some(Tally::default()),
        rtp: Some(RtpStatistics { all: stream, unfollowed: Some(0), sources: Some(vec![source]) }),
        dropped: Some(Dropped { strict_source: 1, overflowed: Some(0), ..Dropped::default() }),
        unsealed: Some(0),
        reported: None,
    };
    assert_eq!(*statistics(&report.caller), of_alice);
    let of_bob = SideStatistics {
        received_rtcp: Some(Tally::default()),
        sent_rtcp: Some(report_sent),
        rtp: Some(RtpStatistics {
            all: StreamStatistics {
                numbers: Some(Numbers::default()),
                payload_types: Some(Vec::new()),
                ..StreamStatistics::default()
            },
            unfollowed: Some(0),
            sources: Some(Vec::new()),
        }),
        dropped: Some(Dropped { overflowed: Some(0), ..Dropped::default() }),
        unsealed: Some(0),
        reported: None,
    };
    assert_eq!(*statistics(&report.callee), of_bob);
}

/// Alice talks, puts bob on hold, and bob goes on sending: the record gives when
/// the call was answered, the direction each party last stated, and what each
/// sent, bob's withheld packets among it.
#[tokio::test(start_paused = true)]
async fn the_record_of_a_call_on_hold_tells_what_each_party_sent_and_last_stated() {
    let sink = Arc::new(Kept::default());
    let to_sink = sink.clone();
    let route = move |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).relay_records(to_sink, DEFAULT_RECORD_BOUND)
    };
    let anchored = Anchored::with("media-statistics-hold", 8, route).await;
    let scene = &anchored.scene;
    let why = "bob keeps sending while held, which the relay withholds from alice";
    scene.h.waive(WaiverScope::rule("media-direction", why).on_party("bob-media"));
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    let alice_plays = alice.say(reference_clip(ClipName::Alice), anchored.at(SIDE_A));
    scene.h.advance(Duration::from_secs(2)).await;
    let alice_sent = alice_plays.await.unwrap();
    reoffer(&anchored, &mut dialog, HOLD, HELD).await;
    let bob_plays = bob.say(reference_clip(ClipName::Bob), anchored.at(SIDE_B));
    scene.h.advance(Duration::from_secs(2)).await;
    let bob_sent = bob_plays.await.unwrap();
    scene.h.advance(HOP * 2).await;
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    settle_until(|| !sink.records().is_empty()).await;

    let records = sink.records();
    let [record] = records.as_slice() else { panic!("one record: {records:#?}") };
    let cdr = &scene.b2bua.cdr_records()[0];
    let answer = cdr.events.iter().find(|event| event.event_type == CdrEventType::Answer);
    assert_eq!(record.answered_at, Some(answer.expect("an answer").timestamp));
    assert!(record.answered_at.unwrap() < record.at);
    let (caller, callee) = sides(record);
    let stated = |direction| SideMedia {
        security: MediaProfile::Rtp,
        suite: None,
        direction: Some(direction),
    };
    assert_eq!((caller.1, callee.1), (stated(Direction::SendOnly), stated(Direction::RecvOnly)));
    let of = |statistics: &SideStatistics| {
        let rtp = statistics.rtp.as_ref().unwrap();
        (rtp.all.packets, rtp.all.numbers.unwrap().lost, statistics.dropped.unwrap().withheld)
    };
    assert_eq!(of(&caller.0), (alice_sent.packets, 0, 0));
    assert_eq!(of(&callee.0), (bob_sent.packets, 0, bob_sent.packets));
    anchored.finish().await;
}

fn sides(record: &MediaRecord) -> ((SideStatistics, SideMedia), (SideStatistics, SideMedia)) {
    let of = |side: &Option<b2bua::anchor::SideRecord>| {
        let side = side.as_ref().unwrap();
        (side.report.statistics.as_deref().unwrap().clone(), side.media)
    };
    (of(&record.caller), of(&record.callee))
}
