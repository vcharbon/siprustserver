//! The relay on the host's own sockets, on loopback: a released pair is free
//! at once, and no address leads the relay's datagrams back to it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use media_relay::{MediaSockets, RelayHandle, RelayNotice};
use media_relay_core::{FarAddress, RelayConfig, SessionId, Side, Source};
use sip_net::{RealSignalingNetwork, SignalingNetwork};
use tokio::sync::mpsc::Receiver;

const INACTIVITY: Duration = Duration::from_secs(30);
/// Below the ports the host hands out.
const FIRST_PORT: u16 = 21000;

/// A loopback address of this process and of the test numbered `test`.
fn own_ip(test: u8) -> IpAddr {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    IpAddr::V4(Ipv4Addr::new(127, 64 + test, high, low.clamp(1, 254)))
}

fn relay_on(
    net: Arc<dyn SignalingNetwork>,
    ip: IpAddr,
    pairs: u16,
) -> (RelayHandle, Receiver<RelayNotice>) {
    let config = RelayConfig::new(ip, FIRST_PORT, pairs, INACTIVITY).unwrap();
    media_relay::spawn(net, config)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_only_pair_of_a_range_is_allocated_again_as_soon_as_it_is_released() {
    let (relay, _notices) = relay_on(Arc::new(RealSignalingNetwork::new()), own_ip(0), 1);
    let mut refused = Vec::new();
    for id in 0..200 {
        refused.extend(relay.allocate(SessionId(id), Side::A).await.err());
        relay.release(SessionId(id)).await.unwrap();
    }
    relay.close().await.unwrap();
    assert_eq!(refused.len(), 0, "the last: {:?}", refused.last());
}

/// Linux takes a datagram sent to the unspecified address to its sender's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_side_stated_at_the_unspecified_address_makes_no_loop() {
    const SESSION: SessionId = SessionId(1);
    let ip = own_ip(1);
    let (relay, _notices) = relay_on(Arc::new(MediaSockets), ip, 4);
    let a = relay.allocate(SESSION, Side::A).await.unwrap();
    relay.allocate(SESSION, Side::B).await.unwrap();
    let far = FarAddress::new("192.0.2.10:4000".parse().unwrap()).with_source(Source::Learned);
    relay.expect_far(SESSION, Side::A, far).await.unwrap();
    let back = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), a.rtp);
    let _ = relay.expect_far(SESSION, Side::B, FarAddress::new(back)).await;

    let party = UdpSocket::bind("127.0.0.2:0").unwrap();
    party.send_to(&[0x80; 172], SocketAddr::new(ip, a.rtp)).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let report = relay.query(SESSION).await.unwrap().unwrap();
    assert_eq!(report.side(Side::A).unwrap().counters.received.packets, 1);
    relay.release(SESSION).await.unwrap();
    relay.close().await.unwrap();
}
