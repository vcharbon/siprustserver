//! A player whose session's sending ended sends nothing more, RTP or RTCP,
//! and still hears its far party.

use rtp_player::{Script, Verb};
use sip_net::{BindUdpOpts, SignalingNetwork};

use crate::scene::{addr, advance, fabric, ms, paired, single, ALICE, BOB, HOP, REPORTS};

const BOB_RTCP: &str = "198.51.100.20:5005";

#[tokio::test(start_paused = true)]
async fn an_ended_player_sends_no_packet_and_no_report_and_hears_on() {
    let net = fabric();
    let alice = paired(&net, ALICE, "alice@192.0.2.10").await;
    let bob = single(&net, BOB).await;
    let bob_rtcp = net.bind_udp(BindUdpOpts::new(addr(BOB_RTCP), 8)).await.unwrap();

    let talking = alice.play(Script::new().then(Verb::Say(vec![0; 16_000])), addr(BOB));
    advance(ms(200)).await;
    alice.end();
    let sent = talking.await.unwrap();
    assert_eq!(sent.packets, 11, "a packet each 20 ms from 0 to 200 ms");

    let answering = bob.say(vec![0; 1600], addr(ALICE));
    advance(REPORTS * 3 + HOP).await;
    answering.await.unwrap();
    assert_eq!(bob.heard().packets, 11, "nothing played past the end");
    assert!(bob_rtcp.try_recv().is_none(), "no report past the end, nor a BYE");
    assert_eq!(alice.heard().packets, 10, "what bob said after the end");

    alice.stop().await;
    assert!(bob_rtcp.try_recv().is_none(), "no BYE at the stop");
    bob.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_play_waiting_for_its_next_packet_ends_with_the_player_not_at_its_deadline() {
    let net = fabric();
    let alice = paired(&net, ALICE, "alice@192.0.2.10").await;
    let script = Script::new().then(Verb::Silence(ms(10_000))).then(Verb::Say(vec![0; 160]));
    let waiting = alice.play(script, addr(BOB));
    advance(ms(100)).await;

    alice.end();
    advance(HOP).await;
    assert!(waiting.is_finished(), "the play ended at once, not at 10 s");
    assert_eq!(waiting.await.unwrap().packets, 0);

    alice.stop().await;
}
