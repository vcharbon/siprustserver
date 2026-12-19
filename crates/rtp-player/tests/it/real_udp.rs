//! The same player on real UDP over loopback, on the real clock: a play of
//! 200 ms reaches the far player whole, paced on its frames.

use std::time::{Duration, Instant};

use rtp_player::{Player, PlayerConfig};
use sip_net::{BindUdpOpts, RealSignalingNetwork, SignalingNetwork};

const LOOPBACK_ANY_PORT: &str = "127.0.0.1:0";

async fn player(net: &RealSignalingNetwork, seed: u64) -> Player {
    let endpoint =
        net.bind_udp(BindUdpOpts::new(LOOPBACK_ANY_PORT.parse().unwrap(), 64)).await.unwrap();
    Player::new(endpoint, PlayerConfig::seeded(seed)).unwrap()
}

#[tokio::test]
async fn a_play_on_real_udp_reaches_the_far_player_paced_on_its_frames() {
    let net = RealSignalingNetwork::new();
    let alice = player(&net, 1).await;
    let bob = player(&net, 2).await;
    let started = Instant::now();
    let sent = alice.say(vec![1000; 1600], bob.local_addr()).await.unwrap();
    let took = started.elapsed();
    assert_eq!((sent.packets, sent.refused), (10, 0));
    assert!(took >= Duration::from_millis(180), "the last frame leaves at 180 ms: {took:?}");

    for _ in 0..30_000 {
        if bob.packets_heard() == 10 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let heard = bob.stop().await;
    assert_eq!((heard.packets, heard.bytes), (sent.packets, sent.bytes));
    assert_eq!(heard.pcm.len(), 1600);
    assert_eq!(heard.sources, [alice.local_addr()]);
    alice.stop().await;
}
