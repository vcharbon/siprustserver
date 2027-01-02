//! A port its host gives no clock.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{
    AnchorCommand, AnchorPort, AnchorSideId, Answer, Direction, Far, Open, Release,
};
use media_anchor::RelayAnchor;
use media_relay_core::RelayConfig;
use sip_clock::testkit::advance_settled;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::scene::{ALICE_MEDIA, BOB_MEDIA, FIRST_PORT, HOP, PAIR, RELAY_IP};

/// It counts all the same, and tells no instant it cannot place.
#[tokio::test(start_paused = true)]
async fn a_port_on_no_clock_leaves_the_instants_out() {
    let net = Arc::new(SimulatedSignalingNetwork::new(1));
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 8, Duration::from_secs(30)).unwrap();
    let (relay, _notices) = media_relay::spawn(net.clone(), config);
    let port = RelayAnchor::new(relay, PAIR);
    let grant = port.open(&Open::new("call-1", PAIR)).await.unwrap();
    let parties = [(AnchorSideId::Caller, ALICE_MEDIA), (AnchorSideId::Callee, BOB_MEDIA)];
    for (side, at) in parties {
        let far = Far::new("call-1", side, at.parse().unwrap(), None, Direction::SendRecv);
        assert_eq!(port.send(&AnchorCommand::Far(far)).await, Ok(Answer::Taken));
    }
    let alice = net.bind_udp(BindUdpOpts::new(ALICE_MEDIA.parse().unwrap(), 64)).await.unwrap();
    alice.send_to(&[0x80, 0, 0, 1, 0, 0, 0, 160, 0, 0, 0, 77], grant.caller).await.unwrap();
    advance_settled(HOP).await;
    let release = AnchorCommand::Release(Release::new("call-1"));
    let Ok(Answer::Released(report)) = port.send(&release).await else {
        panic!("the session is held")
    };
    let all = report.caller.unwrap().statistics.unwrap().rtp.unwrap().all;
    assert_eq!((all.packets, all.first_at, all.last_at), (1, None, None));
}
