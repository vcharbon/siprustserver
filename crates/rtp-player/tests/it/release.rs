//! A player that let go of its far party sends nothing, a report due
//! neither sent nor counted, until a retarget names a far party again.

use sip_net::{BindUdpOpts, SignalingNetwork};

use crate::scene::{addr, advance, fabric, ms, paired, ALICE, BOB, HOP, REPORTS};

const BOB_RTCP: &str = "198.51.100.20:5005";

#[tokio::test(start_paused = true)]
async fn a_released_player_sends_no_report_until_a_retarget_names_its_far_party() {
    let net = fabric();
    let alice = paired(&net, ALICE, "alice@192.0.2.10").await;
    let bob = net.bind_udp(BindUdpOpts::new(addr(BOB), 64)).await.unwrap();
    let bob_rtcp = net.bind_udp(BindUdpOpts::new(addr(BOB_RTCP), 8)).await.unwrap();
    let errors = alice.send_errors();

    let talking = alice.say(vec![0; 16_000], addr(BOB));
    advance(ms(200)).await;
    alice.release();
    let sent = talking.await.unwrap();
    assert_eq!(sent.packets, 11, "a packet each 20 ms from 0 to 200 ms");
    advance(REPORTS * 2 + HOP).await;
    assert_eq!(bob.peek_queued().len(), 11, "no packet past the release");
    assert!(bob_rtcp.try_recv().is_none(), "no report while released");
    assert_eq!(errors.count(), 0, "a report due with no far party counts no error");

    alice.retarget(addr(BOB));
    advance(REPORTS + HOP).await;
    assert!(bob_rtcp.try_recv().is_some(), "a report once the far party is named again");

    alice.stop().await;
}
