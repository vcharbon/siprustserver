//! A pair-bound player's reports and telephone event through the relay, on
//! the run's report: each RTCP compound one record per hop with its packet
//! types and its sender, forwarded unchanged on the odd ports; the event's
//! packets in the RTP stream, which its view shows as one RFC 4733 event and
//! no marker; and no stream of RTCP.

use std::net::SocketAddr;
use std::time::Duration;

use media_harness::player::{HeardEvent, PlayerConfig, Script, ToneEvent, Verb, FRAME_SAMPLES};
use media_harness::{reference_clip, ClipName};
use rtp_trace::{Fate, Flow, MediaRecord, Packet, StreamEventKind, StreamOptions};
use rtp_wire::{PayloadType, Timestamp};
use seq_report::RowKind;

use crate::recorded_media::{consecutive, hop, seqs};
use crate::scene::{Scene, ALICE, BOB, HOP, SESSION};

const ALICE_RTCP: &str = "192.0.2.10:49171";
const BOB_RTCP: &str = "198.51.100.20:5005";
const REPORTS: Duration = Duration::from_secs(1);
const FRAMES: usize = 10;
/// A 100 ms event at 20 ms a packet: an update each packet time from the
/// first after its start to its end, then the final twice again (RFC 4733
/// §2.5.1.4).
const EVENT_PACKETS: usize = 7;
const TELEPHONE_EVENT: u8 = 101;
const SR: u8 = 200;
const SDES: u8 = 202;
const BYE: u8 = 203;

/// The first packet type, the packet types and the sender of each RTCP
/// compound of `records`.
fn compounds(records: &[&MediaRecord]) -> Vec<(u8, Vec<u8>, Option<u32>)> {
    records
        .iter()
        .map(|r| {
            let Packet::Rtcp(rtcp) = r.seen.packet else { panic!("RTCP: {r:?}") };
            let types = rtcp.types.shared_port_types().collect();
            (rtcp.first_type, types, rtcp.sender.map(|s| s.get()))
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_players_reports_and_event_cross_the_relay_as_records_and_one_stream_event() {
    let scene = Scene::new("relay-recorded-reports-and-event");
    let event_type = PayloadType::new(TELEPHONE_EVENT).unwrap();
    let options = StreamOptions { telephone_event: Some(event_type), ..StreamOptions::default() };
    scene.h.read_streams_with(options);
    let (alice_at, bob_at): (SocketAddr, SocketAddr) =
        (ALICE.parse().unwrap(), BOB.parse().unwrap());
    let reporting = PlayerConfig::for_address(alice_at).with_reports(REPORTS, "alice@192.0.2.10");
    let alice = scene.paired("alice", ALICE, reporting).await;
    let bob = scene.paired("bob", BOB, PlayerConfig::for_address(bob_at)).await;
    let (a, b) = scene.call(SESSION).await;
    let (relay_a, relay_b) = (scene.at(a.rtp), scene.at(b.rtp));
    let (relay_a_rtcp, relay_b_rtcp) = (scene.at(a.rtcp), scene.at(b.rtcp));

    let tone = ToneEvent::new(5, Duration::from_millis(100), 10).unwrap();
    let clip = reference_clip(ClipName::Alice)[..FRAMES * FRAME_SAMPLES].to_vec();
    let plays = alice.play(Script::say(clip).then(Verb::Event(tone)), relay_a);
    scene.h.advance(REPORTS + HOP * 2).await;
    assert_eq!(plays.await.unwrap().packets, (FRAMES + EVENT_PACKETS) as u64);
    alice.stop().await;
    scene.h.advance(HOP * 2).await;
    let bob_heard = bob.stop().await;
    let [from_alice] = &bob_heard.streams[..] else { panic!("{:?}", bob_heard.streams) };
    let five = HeardEvent {
        ssrc: from_alice.ssrc,
        event: 5,
        volume: 10,
        at: bob_heard.events[0].at,
        start: bob_heard.events[0].start,
        duration: 800,
        ended: true,
    };
    assert_eq!(bob_heard.events, [five]);
    assert_eq!((bob_heard.rtcp.sender_reports, bob_heard.rtcp.goodbyes), (2, 1));
    scene.relay.release(SESSION).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);

    let trace = report.media();
    let records = trace.records();
    let alice_in = hop(records, alice_at, relay_a);
    let to_bob = hop(records, relay_b, bob_at);
    let rtcp_in = hop(records, ALICE_RTCP.parse().unwrap(), relay_a_rtcp);
    let rtcp_to_bob = hop(records, relay_b_rtcp, BOB_RTCP.parse().unwrap());
    let packets = FRAMES + EVENT_PACKETS;
    assert_eq!(records.len(), 2 * packets + 2 * 2, "bob sends nothing");
    let alice_seqs = consecutive(seqs(&alice_in)[0], packets);
    assert_eq!((seqs(&alice_in), seqs(&to_bob)), (alice_seqs.clone(), alice_seqs));

    let alice_ssrc = Some(from_alice.ssrc.get());
    let sent = vec![(SR, vec![SR, SDES], alice_ssrc), (SR, vec![SR, SDES, BYE], alice_ssrc)];
    assert_eq!(compounds(&rtcp_in), sent, "a report at 1 s, then the last one and a BYE");
    assert_eq!(compounds(&rtcp_to_bob), sent);
    for (packet_in, packet_out) in
        alice_in.iter().zip(&to_bob).chain(rtcp_in.iter().zip(&rtcp_to_bob))
    {
        assert_eq!(packet_out.seen, packet_in.seen, "the relay forwards the packet unchanged");
        assert!(matches!(packet_in.fate, Fate::Delivered { .. }), "{packet_in:?}");
        assert!(packet_out.delivered(), "{packet_out:?}");
    }

    assert_eq!(report.stream_options(), options);
    let streams = report.streams(&options);
    let flows: Vec<Flow> = streams.iter().map(|s| s.flow).collect();
    let flow = |from, to| Flow { from, to, ssrc: from_alice.ssrc };
    assert_eq!(flows, [flow(alice_at, relay_a), flow(relay_b, bob_at)], "no stream of RTCP");
    let pcmu = PayloadType::new(0).unwrap();
    for (stream, on_hop) in streams.iter().zip([&alice_in, &to_bob]) {
        assert_eq!(stream.payload_types, [pcmu, event_type]);
        let clip_start = on_hop[0].seen.rtp().unwrap().timestamp;
        let event_start = Timestamp::new(clip_start.get().wrapping_add((FRAMES * 160) as u32));
        let kinds: Vec<StreamEventKind> = stream.events.iter().map(|e| e.kind).collect();
        let event = StreamEventKind::TelephoneEvent { timestamp: event_start };
        assert_eq!(kinds, [StreamEventKind::Start, event, StreamEventKind::Stop], "no marker");
        assert_eq!(stream.events[1].stamp, on_hop[FRAMES].stamp, "the event's first packet");
    }

    let doc = scenario_harness::report::seq_doc(&report);
    let ladder: Vec<&str> = doc
        .rows
        .iter()
        .filter(|r| matches!(r.kind, RowKind::Media { .. }))
        .map(|r| r.label.as_str())
        .collect();
    let events = ladder.iter().filter(|label| label.contains(" RFC 4733 event at ")).count();
    assert_eq!(events, 2, "the event on the ladder once a hop: {ladder:#?}");
    assert!(!ladder.iter().any(|label| label.ends_with(" marker")), "{ladder:#?}");
}
