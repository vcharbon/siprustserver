//! The media of a relayed call on the run's report: one record per packet on
//! each hop, in stamp order, with its header fields, its payload hash and
//! its fate; one stream view per hop that matches what each party sent; a
//! packet the network lost marked lost; and each packet out of the relay
//! equal by its hash to the packet in, the relay touching no payload.

use std::net::SocketAddr;
use std::sync::Arc;

use media_harness::talker::FRAME_SAMPLES;
use media_harness::{reference_clip, ClipName};
use media_relay_core::RelayConfig;
use rtp_trace::{Fate, Flow, MediaRecord, StreamOptions};
use rtp_wire::Ssrc;
use scenario_harness::Harness;
use sip_net_testkit::Fate as SendFate;

use crate::scene::{
    recorded, Scene, ALICE, BOB, FIRST_PORT, HOP, INACTIVITY, PAIRS, RELAY_IP, SESSION,
};

const ALICE_SSRC: u32 = 0x0a11_ce00;
const BOB_SSRC: u32 = 0x0000_0b0b;
const ALICE_FRAMES: usize = 10;
const BOB_FRAMES: usize = 8;
/// The sequence number of alice's packet the hop from the relay to bob loses.
const LOST_SEQ: u16 = 3;

/// A scene whose fabric loses alice's packet `LOST_SEQ` on its way out of
/// the relay, and delivers every other datagram.
fn lossy_scene(name: &str) -> Scene {
    let fate = Arc::new(|src: SocketAddr, _dst: SocketAddr, raw: &[u8]| {
        let alices = raw.get(8..12) == Some(&ALICE_SSRC.to_be_bytes()[..]);
        let seq = raw.get(2..4).map(|b| u16::from_be_bytes([b[0], b[1]]));
        if src.ip() == RELAY_IP && alices && seq == Some(LOST_SEQ) {
            SendFate::Lose
        } else {
            SendFate::Deliver
        }
    });
    let h = Harness::with_transit_delay_and_send_fate(name, HOP.as_millis() as u64, fate);
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, PAIRS, INACTIVITY).unwrap();
    let (relay, notices) = media_relay::spawn(recorded(&h), config);
    Scene { h, relay, notices }
}

/// The records of the hop from `from` to `to`, in stamp order.
fn hop(records: &[MediaRecord], from: SocketAddr, to: SocketAddr) -> Vec<&MediaRecord> {
    records.iter().filter(|r| r.from == from && r.to == to).collect()
}

fn seqs(records: &[&MediaRecord]) -> Vec<u16> {
    records.iter().map(|r| r.seen.rtp().unwrap().seq.get()).collect()
}

#[tokio::test(start_paused = true)]
async fn a_relayed_call_is_one_record_per_packet_per_hop_and_one_stream_per_hop() {
    let scene = lossy_scene("relay-recorded-media");
    let alice = scene.talker("alice", ALICE).await;
    let bob = scene.talker("bob", BOB).await;
    let (a, b) = scene.call(SESSION).await;
    let (alice_at, bob_at): (SocketAddr, SocketAddr) =
        (ALICE.parse().unwrap(), BOB.parse().unwrap());
    let (relay_a, relay_b) = (scene.at(a.rtp), scene.at(b.rtp));

    let clip = |name, frames| reference_clip(name)[..frames * FRAME_SAMPLES].to_vec();
    let alice_plays = alice.play(clip(ClipName::Alice, ALICE_FRAMES), relay_a, ALICE_SSRC);
    let bob_plays = bob.play(clip(ClipName::Bob, BOB_FRAMES), relay_b, BOB_SSRC);
    scene.h.advance(HOP * 3).await;
    assert_eq!(alice_plays.await.unwrap().packets, ALICE_FRAMES as u64);
    assert_eq!(bob_plays.await.unwrap().packets, BOB_FRAMES as u64);
    scene.h.advance(HOP * 2).await;
    assert_eq!(bob.stop().await.packets, ALICE_FRAMES as u64 - 1, "one packet lost");
    assert_eq!(alice.stop().await.packets, BOB_FRAMES as u64);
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
    let alice_seqs: Vec<u16> = (0..ALICE_FRAMES as u16).collect();
    let bob_seqs: Vec<u16> = (0..BOB_FRAMES as u16).collect();
    assert_eq!((seqs(&alice_in), seqs(&to_bob)), (alice_seqs.clone(), alice_seqs));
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
    assert_eq!(lost, [LOST_SEQ]);
    assert!(to_bob.iter().filter(|r| r.fate != Fate::Lost).all(|r| r.delivered()));

    let streams = report.streams(&StreamOptions::default());
    let views: Vec<(Flow, u64, u64)> =
        streams.iter().map(|s| (s.flow, s.packets, s.lost)).collect();
    let flow = |from, to, ssrc| Flow { from, to, ssrc: Ssrc::new(ssrc) };
    let mut expected = vec![
        (flow(alice_at, relay_a, ALICE_SSRC), ALICE_FRAMES as u64, 0),
        (flow(relay_b, bob_at, ALICE_SSRC), ALICE_FRAMES as u64, 1),
        (flow(bob_at, relay_b, BOB_SSRC), BOB_FRAMES as u64, 0),
        (flow(relay_a, alice_at, BOB_SSRC), BOB_FRAMES as u64, 0),
    ];
    expected.sort_by_key(|(f, ..)| streams.iter().position(|s| s.flow == *f));
    assert_eq!(views, expected);
    for stream in &streams {
        assert_eq!(stream.last_ms - stream.first_ms, 20 * (stream.packets - 1), "{stream:?}");
    }
}
