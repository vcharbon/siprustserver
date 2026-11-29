//! An anchored call written as a capture and read back: a probe on the
//! fabric writes every datagram the call puts on the wire, SIP and media,
//! as a classic pcap; the capture reader finds the media the descriptions
//! state, one record per packet as the run recorded it, and attaches each
//! stream to the leg whose description stated its destination: alice's
//! two streams to the leg she called on, bob's to the leg the B2BUA
//! dialled, a telephone event in alice's, RTCP on each side, and the
//! silence of the party a hold put to receive only.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use media_harness::player::{Codec, Player, PlayerConfig, Script, ToneEvent, Verb, FRAME_SAMPLES};
use media_harness::{reference_clip, ClipName};
use rtp_trace::{Flow, Packet, Seen, StreamEventKind, DEFAULT_GAP_MS};
use rtp_wire::PayloadType;
use scenario_harness::{callflow, Harness, SIMULATED_TRANSIT_DELAY_MS};
use sip_message::ToolReading;
use sip_net_testkit::{Fate, SendFate, SimulatedSignalingNetwork};
use sip_pcap::flow::{build_flows, FlowConfig, Flows};
use sip_pcap::media::{AnnouncedBy, Author};
use sip_pcap::Datagram;

use crate::scene::{Anchored, ALICE_MEDIA, BOB_MEDIA, HOP, SIDE_A, SIDE_B};

const TELEPHONE_EVENT: u8 = 101;
const REPORTS: Duration = Duration::from_secs(1);
/// How long bob's side stays on hold, from the hold's answer to the
/// resume's.
const HELD: Duration = Duration::from_millis(800);

/// Alice's offer: PCMA and telephone events, received at [`ALICE_MEDIA`].
const OFFER: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\ns=-\r\n\
                     c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 8 101\r\n\
                     a=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n";
/// Alice's next version: she sends only, bob on hold (RFC 3264 §8.4).
const HOLD: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                    c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 8 101\r\n\
                    a=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendonly\r\n";
/// Alice's version after that: both ways again.
const RESUME: &str = "v=0\r\no=alice 2890844526 2890844528 IN IP4 192.0.2.10\r\ns=-\r\n\
                      c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 8 101\r\n\
                      a=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n";
/// Bob's answer, received at [`BOB_MEDIA`].
const ANSWER: &str = "v=0\r\no=bob 2808844564 2808844564 IN IP4 198.51.100.20\r\ns=-\r\n\
                      c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 8 101\r\n\
                      a=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n";
/// Bob's answer to the hold: he receives only.
const HELD_ANSWER: &str = "v=0\r\no=bob 2808844564 2808844565 IN IP4 198.51.100.20\r\ns=-\r\n\
                           c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 8 101\r\n\
                           a=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n\
                           a=recvonly\r\n";
/// Bob's answer to the resume.
const RESUMED_ANSWER: &str = "v=0\r\no=bob 2808844564 2808844566 IN IP4 198.51.100.20\r\n\
                              s=-\r\nc=IN IP4 198.51.100.20\r\nt=0 0\r\n\
                              m=audio 5004 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n\
                              a=rtpmap:101 telephone-event/8000\r\n";

/// Every datagram the fabric carries, stamped at its send on the paused
/// clock: what a probe beside every sender writes.
#[derive(Clone, Default)]
struct Probe(Arc<Mutex<Vec<Datagram>>>);

impl Probe {
    /// A harness on a fabric this probe watches.
    fn harness(&self, name: &str) -> Harness {
        let origin = tokio::time::Instant::now();
        let written = self.0.clone();
        let fate: SendFate = Arc::new(move |src, dst, raw: &[u8]| {
            let ts_us = u64::try_from(origin.elapsed().as_micros()).unwrap();
            let datagram = Datagram { ts_us, src, dst, payload: raw.to_vec(), probe: 0 };
            written.lock().unwrap().push(datagram);
            Fate::Deliver
        });
        let net = SimulatedSignalingNetwork::new(SIMULATED_TRANSIT_DELAY_MS).with_send_fate(fate);
        Harness::with_simulated_network(name, net)
    }

    /// What the probe wrote, as a pcap file, read back by the capture
    /// reader.
    fn read_back(&self, name: &str) -> Flows {
        let written = self.0.lock().unwrap().clone();
        let pcap = sip_pcap::pcapout::datagrams_to_pcap(&written).unwrap();
        let path = std::env::temp_dir().join(format!("{name}-{}.pcap", std::process::id()));
        std::fs::write(&path, pcap).unwrap();
        let (datagrams, _) = sip_pcap::read_capture_files(&[&path]).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(datagrams.len(), written.len(), "every datagram reads back");
        build_flows(&datagrams, &FlowConfig::standard(ToolReading::plain_rfc()))
    }
}

/// A PCMA player at `addr`, reporting every [`REPORTS`] when `reports`.
async fn player(anchored: &Anchored, name: &str, addr: &str, reports: bool) -> Player {
    let mut config = PlayerConfig::for_address(addr.parse().unwrap());
    if reports {
        config = config.with_reports(REPORTS, name.to_string());
    }
    config.stream.codec = Codec::Pcma;
    config.stream.event_payload_number = TELEPHONE_EVENT;
    anchored.player_with_rtcp(name, addr, config).await
}

/// `frames` packet times of `clip`'s samples from frame `from`.
fn frames(clip: ClipName, from: usize, frames: usize) -> Vec<i16> {
    reference_clip(clip)[from * FRAME_SAMPLES..(from + frames) * FRAME_SAMPLES].to_vec()
}

#[tokio::test(start_paused = true)]
async fn an_anchored_call_read_back_from_its_capture_is_its_streams_on_its_legs() {
    let name = "anchored-call-captured";
    let probe = Probe::default();
    let anchored = Anchored::on_harness(probe.harness(name), 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = player(&anchored, "alice-media", ALICE_MEDIA, true).await;
    let bob = player(&anchored, "bob-media", BOB_MEDIA, false).await;
    let tone = ToneEvent::new(5, Duration::from_millis(100), 10).unwrap();
    let alice_script = Script::say(frames(ClipName::Alice, 0, 25))
        .then(Verb::Event(tone))
        .then(Verb::Say(frames(ClipName::Alice, 25, 75)));
    let alice_plays = alice.play(alice_script, anchored.at(SIDE_A));
    let bob_script = Script::say(frames(ClipName::Bob, 0, 25))
        .then(Verb::Hold)
        .then(Verb::Say(frames(ClipName::Bob, 25, 25)));
    let bob_plays = bob.play(bob_script, anchored.at(SIDE_B));
    scene.h.advance(Duration::from_millis(600)).await;

    let mut hold = dialog.reinvite(Some(HOLD)).await;
    scene.bob.receive("INVITE").await.respond(200, "OK").with_sdp(HELD_ANSWER).await;
    hold.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HELD).await;
    let mut resume = dialog.reinvite(Some(RESUME)).await;
    scene.bob.receive("INVITE").await.respond(200, "OK").with_sdp(RESUMED_ANSWER).await;
    resume.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    assert!(bob.resume(), "bob's play was held");
    scene.h.advance(Duration::from_secs(2)).await;
    alice_plays.await.unwrap();
    bob_plays.await.unwrap();
    alice.stop().await;
    scene.h.advance(HOP * 2).await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    let alice_sip = scene.alice.addr();
    let (side_a, side_b) = (anchored.at(SIDE_A), anchored.at(SIDE_B));
    let report = anchored.finish().await;

    let flows = probe.read_back(name);
    let seen = |records: &[rtp_trace::MediaRecord]| -> Vec<(SocketAddr, SocketAddr, Seen)> {
        records.iter().map(|r| (r.from, r.to, r.seen)).collect()
    };
    let read = flows.media.trace().records();
    assert_eq!(seen(read), seen(report.media().records()), "one record per packet the run sent");

    let [group] = &flows.groups[..] else { panic!("one call: {:?}", flows.groups) };
    let [a_leg, b_leg] = group.legs[..] else { panic!("two legs: {group:?}") };
    assert_eq!(flows.legs[a_leg].invite_addrs().map(|(from, _)| from), Some(alice_sip));
    let call = flows.media.call(group, DEFAULT_GAP_MS);

    let (alice_at, bob_at): (SocketAddr, SocketAddr) =
        (ALICE_MEDIA.parse().unwrap(), BOB_MEDIA.parse().unwrap());
    let paths: Vec<(SocketAddr, SocketAddr)> =
        call.streams.iter().map(|s| (s.view.flow.from, s.view.flow.to)).collect();
    for path in [(alice_at, side_a), (side_b, bob_at), (bob_at, side_b), (side_a, alice_at)] {
        assert_eq!(paths.iter().filter(|p| **p == path).count(), 1, "{path:?} in {paths:?}");
    }
    assert_eq!(paths.len(), 4, "one stream each way on each side");

    let event = PayloadType::new(TELEPHONE_EVENT);
    for stream in &call.streams {
        let flow = stream.view.flow;
        let statement = &flows.media.statements()[stream.attachment.statement];
        let alice_side = flow.from == alice_at || flow.to == alice_at;
        assert_eq!(statement.leg, if alice_side { a_leg } else { b_leg }, "{flow:?}");
        assert_eq!(stream.attachment.announced_by, AnnouncedBy::Both, "{flow:?}");
        let toward_the_caller = flow.to == alice_at || flow.to == side_b;
        let author = if toward_the_caller { Author::Caller } else { Author::Callee };
        assert_eq!(statement.author, Some(author), "{flow:?}");
        assert_eq!(stream.telephone_event, event);
    }

    let kinds = |from: SocketAddr, to: SocketAddr| -> Vec<StreamEventKind> {
        let stream = call.streams.iter().find(|s| (s.view.flow.from, s.view.flow.to) == (from, to));
        stream.unwrap().view.events.iter().map(|e| e.kind).collect()
    };
    for (from, to) in [(alice_at, side_a), (side_b, bob_at)] {
        let events = kinds(from, to);
        let telephone_events =
            events.iter().filter(|k| matches!(k, StreamEventKind::TelephoneEvent { .. })).count();
        assert_eq!(telephone_events, 1, "alice's event on each hop: {events:?}");
    }
    let held_for = u64::try_from(HELD.as_millis()).unwrap();
    for (from, to) in [(bob_at, side_b), (side_a, alice_at)] {
        let events = kinds(from, to);
        let held = events
            .iter()
            .any(|k| matches!(k, StreamEventKind::Gap { silent_ms } if *silent_ms >= held_for));
        assert!(held, "bob's silence while held, on each hop: {events:?}");
    }

    let rtcp_paths: Vec<(SocketAddr, SocketAddr)> = call
        .trace
        .records()
        .iter()
        .filter(|r| matches!(r.seen.packet, Packet::Rtcp(_)))
        .map(|r| (r.from, r.to))
        .collect();
    let above = |at: SocketAddr| SocketAddr::new(at.ip(), at.port() + 1);
    assert!(rtcp_paths.iter().all(|(from, _)| *from == above(alice_at) || *from == above(side_b)));
    for (from, to) in [(alice_at, side_a), (side_b, bob_at)] {
        let path = (above(from), above(to));
        assert!(rtcp_paths.contains(&path), "RTCP on {path:?}: {rtcp_paths:?}");
        let rtcp_flow = call
            .trace
            .flows()
            .find(|f: &&Flow| (f.from, f.to) == path)
            .expect("the reports name their sender");
        let statement = flows.media.attachment(rtcp_flow).unwrap().statement;
        let alice_side = path.0 == above(alice_at) || path.1 == above(alice_at);
        let leg = flows.media.statements()[statement].leg;
        assert_eq!(leg, if alice_side { a_leg } else { b_leg }, "{path:?}");
    }
}
