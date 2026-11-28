//! RTCP crosses the relay both ways on the pairs' odd ports, from the other
//! side's odd port, with no RTP sent: each party's RTCP address is its stated
//! RTP port plus one. RTCP from another port of a party's IP is dropped and
//! counted, and reaches no one.

use media::rtp::rtcp::{encode_receiver_report, encode_sender_report, SenderReportFields};
use media_relay_core::Side;

use crate::scene::{Scene, ALICE, BOB, HOP, SESSION};

const ALICE_RTCP: &str = "192.0.2.10:49171";
const ALICE_OTHER_PORT: &str = "192.0.2.10:40001";
const BOB_RTCP: &str = "198.51.100.20:5005";

#[tokio::test(start_paused = true)]
async fn rtcp_crosses_both_ways_on_the_odd_ports_from_the_stated_rtcp_addresses() {
    let scene = Scene::new("relay-rtcp-both-ways");
    let alice = scene.talker("alice", ALICE).await;
    let alice_rtcp = scene.talker("alice-rtcp", ALICE_RTCP).await;
    let alice_other = scene.talker("alice-other-port", ALICE_OTHER_PORT).await;
    let bob = scene.talker("bob", BOB).await;
    let bob_rtcp = scene.talker("bob-rtcp", BOB_RTCP).await;
    let (a, b) = scene.call(SESSION).await;
    let alice_report = encode_receiver_report(0x0A11_CE00);
    let bob_report = encode_sender_report(&SenderReportFields {
        ssrc: 0x0000_0B0B,
        ntp_ms: 400,
        rtp_timestamp: 160,
        packet_count: 1,
        octet_count: 160,
    });
    assert_ne!(alice_report.len(), bob_report.len(), "each party's report is told by its length");

    alice_rtcp.send(&alice_report, scene.at(a.rtcp)).await;
    bob_rtcp.send(&bob_report, scene.at(b.rtcp)).await;
    alice_other.send(&alice_report, scene.at(a.rtcp)).await;
    scene.h.advance(HOP * 2).await;

    let report = scene.relay.query(SESSION).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap();
    assert_eq!(side_a.counters.received.packets, 1, "alice's report, and no RTP");
    assert_eq!(side_a.counters.dropped_strict_source, 1, "the other port of alice's IP");
    let bob_heard = bob_rtcp.stop().await;
    assert_eq!((bob_heard.packets, bob_heard.bytes), (1, alice_report.len() as u64));
    assert_eq!(bob_heard.sources, vec![scene.at(b.rtcp)], "from bob's side's odd port");
    let alice_heard = alice_rtcp.stop().await;
    assert_eq!((alice_heard.packets, alice_heard.bytes), (1, bob_report.len() as u64));
    assert_eq!(alice_heard.sources, vec![scene.at(a.rtcp)], "from alice's side's odd port");
    assert_eq!(alice_other.stop().await.packets, 0);
    assert_eq!((alice.stop().await.packets, bob.stop().await.packets), (0, 0), "no RTP");

    scene.relay.release(SESSION).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}
