//! A pair-bound player's reports carry a report block of each source it
//! heard since its last report (RFC 3550 §6.4), read here off the far
//! party's RTCP port.

use rtp_player::{Player, PlayerConfig, Script, Verb};
use rtp_wire::rtcp::{self, RtcpView};
use sip_net::{BindUdpOpts, SignalingNetwork};

use crate::scene::{addr, advance, fabric, ms, paired, single, ALICE, BOB, HOP, REPORTS};

const BOB_RTCP: &str = "198.51.100.20:5005";

#[tokio::test(start_paused = true)]
async fn a_report_carries_the_block_of_the_source_heard() {
    let net = fabric();
    let alice = paired(&net, ALICE, "alice@192.0.2.10").await;
    let bob = single(&net, BOB).await;
    let bob_rtcp = net.bind_udp(BindUdpOpts::new(addr(BOB_RTCP), 8)).await.unwrap();

    let listening = alice.play(Script::new().then(Verb::Silence(ms(1500))), addr(BOB));
    let talking = bob.say(vec![0; 8000], addr(ALICE));
    advance(ms(1000) + HOP * 2).await;
    let bob_sent = talking.await.unwrap();
    assert_eq!(bob_sent.packets, 50);

    let datagram = bob_rtcp.try_recv().expect("alice's report at 1 s");
    let mut blocks = Vec::new();
    for packet in rtcp::packets(&datagram.raw) {
        match packet.unwrap().view().unwrap() {
            RtcpView::ReceiverReport(rr) => blocks.extend(rr.reports()),
            RtcpView::SenderReport(_) => panic!("alice sent no RTP"),
            _ => {}
        }
    }
    let heard_ssrc = alice.heard().streams[0].ssrc;
    let [block] = &blocks[..] else { panic!("one source heard: {blocks:?}") };
    assert_eq!(block.ssrc, heard_ssrc);
    assert_eq!((block.fraction_lost, block.cumulative_lost), (0, 0));
    assert_eq!(block.jitter, 0, "the fabric's transit is constant");
    assert_eq!((block.last_sr, block.delay_since_last_sr), (0, 0), "bob sends no SR");

    listening.await.unwrap();
    alice.stop().await;
    bob.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_player_with_no_far_address_sends_no_report_and_counts_no_error() {
    let net = fabric();
    let alice = paired(&net, ALICE, "alice@192.0.2.10").await;
    let errors = alice.send_errors();
    advance(REPORTS * 2 + HOP).await;
    assert_eq!(errors.count(), 0, "two reports due, none sent");
    alice.stop().await;
    assert_eq!(errors.count(), 0, "nor its goodbye");
}

#[tokio::test(start_paused = true)]
async fn a_report_due_before_the_player_has_a_far_address_uses_up_none_of_its_limit() {
    let net = fabric();
    let config = PlayerConfig::for_address(addr(ALICE))
        .with_reports(REPORTS, "alice@192.0.2.10")
        .with_report_limit(2);
    let alice = Player::bind(&net, addr(ALICE), config).await.unwrap();
    let bob_rtcp = net.bind_udp(BindUdpOpts::new(addr(BOB_RTCP), 8)).await.unwrap();
    advance(REPORTS * 2 + HOP).await;

    let playing = alice.play(Script::new().then(Verb::Silence(ms(3500))), addr(BOB));
    advance(REPORTS * 3 + HOP * 2).await;
    let mut reports = 0;
    while bob_rtcp.try_recv().is_some() {
        reports += 1;
    }
    assert_eq!(reports, 2, "the two its limit allows, once it has an address to send them to");

    playing.await.unwrap();
    alice.stop().await;
}
