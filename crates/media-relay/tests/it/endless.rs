//! A port that has one more datagram each time it is asked. The relay ends
//! all the same, closed or its last handle dropped, and leaves the port free;
//! and what it drains of it for a statement is bounded.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use media_relay::{RelayHandle, RelayNotice};
use media_relay_core::{FarAddress, RelayConfig, SessionId, Side};
use sip_net::{
    BindError, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use tokio::sync::mpsc::Receiver;

use crate::keyring::{on_both, Keyring, Media};

const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
/// The most datagrams a port's socket is taken to hold.
const HELD_AT_MOST: usize = 128;

/// A network whose ports never run dry for who awaits them, when `awaited`,
/// and for who looks.
#[derive(Clone, Default)]
struct Endless {
    awaited: bool,
    bound: Arc<Mutex<BTreeSet<SocketAddr>>>,
    looked_at: Arc<AtomicUsize>,
}

struct Port {
    net: Endless,
    at: SocketAddr,
}

impl Drop for Port {
    fn drop(&mut self) {
        self.net.bound.lock().unwrap().remove(&self.at);
    }
}

fn datagram() -> UdpPacket {
    UdpPacket::unparsed(vec![0x80; 172], ALICE.parse().unwrap(), 0)
}

#[async_trait]
impl SignalingNetwork for Endless {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        self.bound.lock().unwrap().insert(opts.addr);
        Ok(Box::new(Port { net: self.clone(), at: opts.addr }))
    }
    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        Vec::new()
    }
    fn transit_delay_ms(&self) -> Option<u64> {
        None
    }
    fn in_flight(&self) -> i64 {
        0
    }
    fn bump_in_flight(&self, _delta: i64) {}
    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        Vec::new()
    }
    async fn await_in_flight(&self, _timeout: Duration) {}
}

#[async_trait]
impl UdpEndpoint for Port {
    async fn send_to(&self, _: &[u8], _: SocketAddr) -> Result<(), SendError> {
        Ok(())
    }
    async fn recv(&self) -> Option<UdpPacket> {
        if !self.net.awaited {
            std::future::pending::<()>().await;
        }
        Some(datagram())
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.net.looked_at.fetch_add(1, Ordering::Relaxed);
        Some(datagram())
    }
    fn local_addr(&self) -> SocketAddr {
        self.at
    }
    fn queue_depth(&self) -> usize {
        0
    }
    fn arrival_age(&self, _arrival_ms: u64) -> Duration {
        Duration::ZERO
    }
    fn queue_max(&self) -> usize {
        1
    }
    fn counters(&self) -> UdpEndpointCounters {
        UdpEndpointCounters::default()
    }
}

/// A call on a relay on `net`, whose every datagram is a forgery where its sides
/// are secured.
async fn call(media: Media, net: &Endless) -> (RelayHandle, Receiver<RelayNotice>, Keyring) {
    let config = RelayConfig::new(RELAY_IP, 30000, 2, Duration::from_secs(30)).unwrap();
    let (relay, notices) = media_relay::spawn(Arc::new(net.clone()), config);
    let keys = Keyring::new(media);
    for (side, party) in [(Side::A, ALICE), (Side::B, BOB)] {
        keys.open(&relay, SESSION, "endless", side).await;
        let far = FarAddress::new(party.parse().unwrap());
        keys.state(&relay, SESSION, side, far).await.unwrap();
    }
    (relay, notices, keys)
}

async fn closes(media: Media) {
    let net = Endless { awaited: true, ..Endless::default() };
    let (relay, _notices, _) = call(media, &net).await;
    assert_eq!(net.bound.lock().unwrap().len(), 4);
    let closed = tokio::time::timeout(Duration::from_secs(3), relay.close()).await;
    closed.expect("close answers").unwrap();
    assert!(net.bound.lock().unwrap().is_empty(), "the ports are free");
}

async fn ends_with_its_last_handle(media: Media) {
    let net = Endless { awaited: true, ..Endless::default() };
    let (relay, mut notices, _) = call(media, &net).await;
    drop(relay);
    let over = tokio::time::timeout(Duration::from_secs(3), notices.recv()).await;
    assert!(over.expect("the relay ends").is_none(), "a close tells no session gone");
    assert!(net.bound.lock().unwrap().is_empty(), "the ports are free");
}

async fn a_relay_closes_while_a_port_stays_busy(media: Media) {
    closes(media).await;
}

async fn a_relay_closes_while_a_port_of_an_owners_own_thread_stays_busy(media: Media) {
    closes(media).await;
}

async fn a_relay_without_a_handle_ends_while_a_port_stays_busy(media: Media) {
    ends_with_its_last_handle(media).await;
}

async fn a_relay_without_a_handle_ends_while_a_port_of_an_owners_own_thread_stays_busy(
    media: Media,
) {
    ends_with_its_last_handle(media).await;
}

on_both!(
    #[tokio::test]
    a_relay_closes_while_a_port_stays_busy
);
on_both!(
    #[tokio::test]
    a_relay_without_a_handle_ends_while_a_port_stays_busy
);
on_both!(
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    a_relay_closes_while_a_port_of_an_owners_own_thread_stays_busy
);
on_both!(
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    a_relay_without_a_handle_ends_while_a_port_of_an_owners_own_thread_stays_busy
);
on_both!(a_statement_takes_no_more_of_a_port_than_its_socket_held);

async fn a_statement_takes_no_more_of_a_port_than_its_socket_held(media: Media) {
    let net = Endless::default();
    let (relay, _notices, keys) = call(media, &net).await;
    let before = net.looked_at.load(Ordering::Relaxed);
    let far = FarAddress::new(ALICE.parse().unwrap());
    keys.state(&relay, SESSION, Side::A, far).await.unwrap();
    let looked_at = net.looked_at.load(Ordering::Relaxed) - before;
    assert!(looked_at <= 2 * HELD_AT_MOST, "{looked_at} of two ports");
    relay.close().await.unwrap();
}
