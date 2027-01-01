//! The relay on the host's own sockets ([`MediaSockets`]) when its owner's
//! thread does not keep up: what it has not read waits in the socket, as
//! many bytes as the kernel charges its buffer, the rest is counted, and a
//! stall of 100 ms loses nothing, of large audio packets either. A released
//! pair is free at once.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use media_relay::{MediaSockets, RelayHandle, RelayNotice};
use media_relay_core::{FarAddress, RelayConfig, Release, SessionId, Side, Source};
use tokio::sync::mpsc::Receiver;

const INACTIVITY: Duration = Duration::from_secs(30);
/// Below the ports the host hands out.
const FIRST_PORT: u16 = 21000;
const SESSION: SessionId = SessionId(1);
const G711: [u8; 172] = [0x80; 172];
/// An audio packet of 640 octets, its RTP header included.
const LARGE: [u8; 652] = [0x80; 652];
/// The most G.711 packets the buffer holds on the loopback, which charges
/// each under 1 KiB, and the fewest it has room for on any card.
const HELD_AT_MOST: u64 = 72;
const HELD_AT_LEAST: u64 = 16;
/// Those of 100 ms.
const STALL: u64 = 5;

/// A loopback address of this process and of the test numbered `test`.
fn own_ip(test: u8) -> IpAddr {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    IpAddr::V4(Ipv4Addr::new(127, 96 + test, high, low.clamp(1, 254)))
}

fn relay_on(ip: IpAddr, pairs: u16) -> (RelayHandle, Receiver<RelayNotice>) {
    let config = RelayConfig::new(ip, FIRST_PORT, pairs, INACTIVITY).unwrap();
    media_relay::spawn(Arc::new(MediaSockets), config)
}

fn party(test: u8) -> UdpSocket {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    UdpSocket::bind((Ipv4Addr::new(127, 112 + test, high, low.clamp(1, 254)), 0)).unwrap()
}

/// A call of `caller` and `callee` on `relay`: side A's RTP port.
async fn call(relay: &RelayHandle, caller: &UdpSocket, callee: &UdpSocket) -> u16 {
    let a = relay.allocate(SESSION, Side::A).await.unwrap();
    relay.allocate(SESSION, Side::B).await.unwrap();
    for (side, party) in [(Side::A, caller), (Side::B, callee)] {
        let far = FarAddress::new(party.local_addr().unwrap());
        relay.expect_far(SESSION, side, far).await.unwrap();
    }
    a.rtp
}

/// The relay runs on this thread alone, so it reads nothing while the test
/// sends: each send is at the socket when it returns.
#[tokio::test]
async fn a_backlog_waits_in_the_socket_and_what_finds_it_full_is_counted() {
    let ip = own_ip(0);
    let (relay, _notices) = relay_on(ip, 2);
    let (alice, bob) = (party(0), party(1));
    let port = call(&relay, &alice, &bob).await;
    let sent = 200;
    for _ in 0..sent {
        alice.send_to(&G711, (ip, port)).unwrap();
    }
    let status = relay.status().await.unwrap();
    assert!(status.overflowed >= sent - HELD_AT_MOST, "{status:?}");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let Release::Released(report) = relay.release(SESSION).await.unwrap() else {
        panic!("the session is held");
    };
    let received = report.side(Side::A).unwrap().counters.received.packets;
    assert!((HELD_AT_LEAST..=HELD_AT_MOST).contains(&received), "{received} waited");
    let status = relay.status().await.unwrap();
    assert_eq!(received + status.overflowed + status.stale_arrivals, sent);
    relay.close().await.unwrap();
}

/// `bursts` bursts of `packets` of `packet`, each at a relay that reads none
/// before the burst is whole: all of them reach Bob.
async fn bursts_lose_nothing(test: u8, bursts: usize, packets: usize, packet: &[u8]) {
    let ip = own_ip(test);
    let (relay, _notices) = relay_on(ip, 2);
    let (alice, bob) = (party(2 * test), party(2 * test + 1));
    let port = call(&relay, &alice, &bob).await;
    bob.set_nonblocking(true).unwrap();
    let mut buf = [0; 2048];
    let mut heard = 0;
    for _ in 0..bursts {
        for _ in 0..packets {
            alice.send_to(packet, (ip, port)).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        heard += (0..).take_while(|_| bob.recv_from(&mut buf).is_ok()).count();
    }
    assert_eq!(heard, bursts * packets);
    assert_eq!(relay.status().await.unwrap().overflowed, 0);
    relay.close().await.unwrap();
}

/// Eight times what 100 ms bring.
#[tokio::test]
async fn a_stall_of_a_hundred_milliseconds_loses_nothing_with_room_to_spare() {
    bursts_lose_nothing(4, 10, 40, &G711).await;
}

#[tokio::test]
async fn a_burst_of_twenty_large_audio_packets_loses_nothing() {
    bursts_lose_nothing(5, 1, 20, &LARGE).await;
}

/// Alice's backlog, sent before her side is stated elsewhere, goes to Bob and
/// teaches the side nothing: it learns the one who sends next.
#[tokio::test]
async fn what_waits_in_a_socket_is_older_than_the_statement() {
    let ip = own_ip(2);
    let (relay, _notices) = relay_on(ip, 2);
    let (alice, bob, moved) = (party(4), party(5), party(6));
    let port = call(&relay, &alice, &bob).await;
    for _ in 0..STALL {
        alice.send_to(&G711, (ip, port)).unwrap();
    }
    let near_alice = SocketAddr::new(alice.local_addr().unwrap().ip(), 9);
    let far = FarAddress::new(near_alice).with_source(Source::Learned);
    relay.expect_far(SESSION, Side::A, far).await.unwrap();
    moved.send_to(&G711, (ip, port)).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let report = relay.query(SESSION).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap();
    assert_eq!(side_a.learned.rtp, Some(moved.local_addr().unwrap()));
    assert_eq!(side_a.counters.received.packets, STALL + 1);
    relay.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pair_is_allocated_again_as_soon_as_it_is_released_under_traffic() {
    let ip = own_ip(3);
    let (relay, _notices) = relay_on(ip, 2);
    let (alice, bob) = (party(7), party(8));
    for _ in 0..200 {
        let port = call(&relay, &alice, &bob).await;
        for _ in 0..3 {
            alice.send_to(&G711, (ip, port)).unwrap();
        }
        assert!(matches!(relay.release(SESSION).await.unwrap(), Release::Released(_)));
    }
    let status = relay.status().await.unwrap();
    assert_eq!((status.panics, status.send_errors, status.counters.free_pairs), (0, 0, 2));
    relay.close().await.unwrap();
}
