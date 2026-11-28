//! The media of a relayed call on the run's report: one record per packet on
//! each hop, in stamp order, with its header fields, its payload hash and
//! its fate; one stream view per hop that matches what each party sent; a
//! packet the network lost marked lost; and each packet out of the relay
//! equal by its hash to the packet in, the relay touching no payload, which
//! the media rules count per hop in.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use media_harness::player::FRAME_SAMPLES;
use media_harness::{reference_clip, ClipName};
use rtp_rules::{Forwarding, Rule};
use rtp_trace::{Fate, Flow, MediaRecord, StreamOptions};
use rtp_wire::{RtpPacket, Seq};
use scenario_harness::Harness;
use sip_net_testkit::Fate as SendFate;

use crate::scene::{Scene, ALICE, BOB, HOP, PAIRS, RELAY_IP, SESSION};

const ALICE_FRAMES: usize = 10;
const BOB_FRAMES: usize = 8;
/// The packet of alice's stream, counted from 0, the hop from the relay to
/// bob loses.
const LOST_INDEX: u16 = 3;

/// A scene whose fabric loses the RTP packet [`LOST_INDEX`] sequence
/// numbers after the first the relay sends bob, and delivers every other
/// datagram.
fn lossy_scene(name: &str) -> Scene {
    let bob: SocketAddr = BOB.parse().unwrap();
    let first_to_bob: OnceLock<Seq> = OnceLock::new();
    let fate = Arc::new(move |src: SocketAddr, dst: SocketAddr, raw: &[u8]| {
        let Ok(rtp) = RtpPacket::parse(raw) else { return SendFate::Deliver };
        if src.ip() != RELAY_IP || dst != bob {
            return SendFate::Deliver;
        }
        let first = *first_to_bob.get_or_init(|| rtp.seq());
        if rtp.seq() == Seq::new(first.get().wrapping_add(LOST_INDEX)) {
            SendFate::Lose
        } else {
            SendFate::Deliver
        }
    });
    let h = Harness::with_transit_delay_and_send_fate(name, HOP.as_millis() as u64, fate);
    Scene::on(h, PAIRS)
}

/// The records of the hop from `from` to `to`, in stamp order.
pub fn hop(records: &[MediaRecord], from: SocketAddr, to: SocketAddr) -> Vec<&MediaRecord> {
    records.iter().filter(|r| r.from == from && r.to == to).collect()
}

/// The sequence numbers of `records`, each an RTP packet.
pub fn seqs(records: &[&MediaRecord]) -> Vec<u16> {
    records.iter().map(|r| r.seen.rtp().unwrap().seq.get()).collect()
}

/// `count` sequence numbers from `first`, one apart, wrapping.
pub fn consecutive(first: u16, count: usize) -> Vec<u16> {
    (0..count as u16).map(|i| first.wrapping_add(i)).collect()
}

#[tokio::test(start_paused = true)]
async fn a_relayed_call_is_one_record_per_packet_per_hop_and_one_stream_per_hop() {
    let scene = lossy_scene("relay-recorded-media");
    let alice = scene.player("alice", ALICE).await;
    let bob = scene.player("bob", BOB).await;
    let (a, b) = scene.call(SESSION).await;
    let (alice_at, bob_at): (SocketAddr, SocketAddr) =
        (ALICE.parse().unwrap(), BOB.parse().unwrap());
    let (relay_a, relay_b) = (scene.at(a.rtp), scene.at(b.rtp));

    let clip = |name, frames| reference_clip(name)[..frames * FRAME_SAMPLES].to_vec();
    let alice_plays = alice.say(clip(ClipName::Alice, ALICE_FRAMES), relay_a);
    let bob_plays = bob.say(clip(ClipName::Bob, BOB_FRAMES), relay_b);
    scene.h.advance(HOP * 3).await;
    assert_eq!(alice_plays.await.unwrap().packets, ALICE_FRAMES as u64);
    assert_eq!(bob_plays.await.unwrap().packets, BOB_FRAMES as u64);
    scene.h.advance(HOP * 2).await;
    let bob_heard = bob.stop().await;
    let alice_heard = alice.stop().await;
    let ([from_alice], [from_bob]) = (&bob_heard.streams[..], &alice_heard.streams[..]) else {
        panic!("one stream each way: {:?} {:?}", bob_heard.streams, alice_heard.streams)
    };
    assert_eq!((from_alice.expected, from_alice.received), (ALICE_FRAMES as u64, 9), "one lost");
    assert_eq!((from_bob.expected, from_bob.received), (BOB_FRAMES as u64, BOB_FRAMES as u64));
    scene.relay.release(SESSION).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);

    let trace = report.media();
    let records = trace.records();
    assert!(records.windows(2).all(|w| w[0].stamp < w[1].stamp), "in stamp order");
    let alice_in = hop(records, alice_at, relay_a);
    let to_bob = hop(records, relay_b, bob_at);
    let bob_in = hop(records, bob_at, relay_b);
    let to_alice = hop(records, relay_a, alice_at);
    assert_eq!(records.len(), 2 * (ALICE_FRAMES + BOB_FRAMES));
    let alice_seqs = consecutive(seqs(&alice_in)[0], ALICE_FRAMES);
    let bob_seqs = consecutive(seqs(&bob_in)[0], BOB_FRAMES);
    assert_eq!((seqs(&alice_in), seqs(&to_bob)), (alice_seqs.clone(), alice_seqs.clone()));
    assert_eq!((seqs(&bob_in), seqs(&to_alice)), (bob_seqs.clone(), bob_seqs));

    for (packet_in, packet_out) in alice_in.iter().zip(&to_bob).chain(bob_in.iter().zip(&to_alice))
    {
        assert_eq!(packet_out.seen, packet_in.seen, "the relay forwards the packet unchanged");
        let Fate::Delivered { stamp: landed, at_ms } = packet_in.fate else {
            panic!("every packet reaches the relay: {packet_in:?}")
        };
        assert_eq!(at_ms, packet_in.at_ms + HOP.as_millis() as u64);
        assert!(packet_out.stamp > landed, "forwarded after it landed");
    }
    let lost: Vec<u16> =
        to_bob.iter().filter(|r| r.fate == Fate::Lost).map(|r| seqs(&[r])[0]).collect();
    assert_eq!(lost, [alice_seqs[usize::from(LOST_INDEX)]]);
    assert!(to_bob.iter().filter(|r| r.fate != Fate::Lost).all(|r| r.delivered()));

    let streams = report.streams(&StreamOptions::default());
    let views: Vec<(Flow, u64, u64, u64)> =
        streams.iter().map(|s| (s.flow, s.packets, s.delivered, s.lost)).collect();
    let flow = |from, to, ssrc| Flow { from, to, ssrc };
    let (alice_frames, bob_frames) = (ALICE_FRAMES as u64, BOB_FRAMES as u64);
    let mut expected = vec![
        (flow(alice_at, relay_a, from_alice.ssrc), alice_frames, alice_frames, 0),
        (flow(relay_b, bob_at, from_alice.ssrc), alice_frames, alice_frames - 1, 1),
        (flow(bob_at, relay_b, from_bob.ssrc), bob_frames, bob_frames, 0),
        (flow(relay_a, alice_at, from_bob.ssrc), bob_frames, bob_frames, 0),
    ];
    expected.sort_by_key(|(f, ..)| streams.iter().position(|s| s.flow == *f));
    assert_eq!(views, expected);
    for stream in &streams {
        assert_eq!(stream.last_ms - stream.first_ms, 20 * (stream.packets - 1), "{stream:?}");
    }

    let all = |n: u64| Forwarding { sent: n, forwarded: n, ..Forwarding::default() };
    let forwarding =
        vec![((alice_at, relay_a), all(alice_frames)), ((bob_at, relay_b), all(bob_frames))];
    let mut expected = forwarding.clone();
    expected.sort_by_key(|(hop, _)| *hop);
    assert_eq!(report.media_forwarding(), expected, "the relay forwards every packet in, once");
    assert!(report.media_findings().iter().all(|f| f.rule() != Rule::PassThrough));
}
