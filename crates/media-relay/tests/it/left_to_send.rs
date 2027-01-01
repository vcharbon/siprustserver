//! What an owner decides of a port's datagrams as it takes a statement, and
//! leaves to the port's task to send: no more than a socket holds, however
//! many statements come, and nothing for an address a side is moved from.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use media_relay::MediaSockets;
use media_relay_core::{Direction, FarAddress, RelayConfig, SessionId, Side};
use sip_clock::testkit::{advance_settled, settle};

use crate::by_hand::{learned, Hands, Ways};
use crate::keyring::{on_both, Media};

on_both!(
    statements_in_a_row_leave_no_more_than_a_socket_holds,
    nothing_leaves_for_the_address_a_side_is_moved_from,
    nothing_leaves_for_a_side_once_closed,
    a_statement_that_leaves_a_side_where_it_is_drops_nothing,
    a_datagram_in_hand_goes_to_where_the_side_is_moved
);

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.50:5004";
const BOB_MOVED: &str = "198.51.100.51:5004";
const MS: Duration = Duration::from_millis(1);
/// The most datagrams a port's socket holds, and the one its task has.
const HELD_AT_MOST: u64 = 128 + 1;

fn stated(party: &str) -> FarAddress {
    FarAddress::new(party.parse().unwrap())
}

/// The statement that closes a side.
fn closed() -> FarAddress {
    FarAddress { rtcp: None, ..stated("0.0.0.0:9") }.with_direction(Direction::Inactive)
}

/// Twenty statements that change nothing, sixty datagrams before each, at a
/// relay that sends none meanwhile.
async fn statements_in_a_row_leave_no_more_than_a_socket_holds(media: Media) {
    let hands = Hands::new(Ways { media, send: MS, ..Ways::default() });
    let (a, _) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    let mut put = 0;
    for _ in 0..20 {
        for _ in 0..60 {
            hands.put(a.rtp, ALICE, put);
            put += 1;
        }
        hands.state(SESSION, Side::A, stated(ALICE)).await.unwrap();
        settle().await;
    }
    let at_once = hands.sent().len();
    advance_settled(2000 * MS).await;

    let sent = u64::try_from(hands.sent().len()).unwrap();
    let held = sent - u64::try_from(at_once).unwrap();
    assert!(held <= HELD_AT_MOST, "{held} were held to be sent");
    let status = hands.relay.status().await.unwrap();
    assert_eq!(sent + status.send_errors, u64::from(put), "the rest is counted");
    let report = hands.relay.query(SESSION).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap().counters;
    assert_eq!((side_a.received.packets, side_a.dropped_strict_source), (u64::from(put), 0));
    hands.relay.close().await.unwrap();
}

/// Sixty datagrams of Alice's are decided by a statement of her side, which
/// changes nothing, and Bob's side is then stated as `bob`: what leaves for
/// him after that answer, in all and to where he was, and what is counted
/// not sent.
async fn after_bob_is_stated(media: Media, bob: FarAddress) -> (usize, usize, u64) {
    let hands = Hands::new(Ways { media, ..Ways::default() });
    let (a, _) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    for number in 0..60 {
        hands.put(a.rtp, ALICE, number);
    }
    hands.state(SESSION, Side::A, stated(ALICE)).await.unwrap();
    hands.state(SESSION, Side::B, bob).await.unwrap();
    let before = hands.sent().len();
    assert!(before < 60, "some wait still");
    advance_settled(5 * MS).await;

    let sent = hands.sent();
    let old = sent.iter().skip(before).filter(|sent| sent.to == BOB.parse().unwrap()).count();
    let unsent = hands.relay.status().await.unwrap().send_errors;
    let all = u64::try_from(sent.len()).unwrap() + unsent;
    assert_eq!(all, 60, "each is sent or counted");
    hands.relay.close().await.unwrap();
    (sent.len() - before, old, unsent)
}

async fn nothing_leaves_for_the_address_a_side_is_moved_from(media: Media) {
    let (_, old, unsent) = after_bob_is_stated(media, learned(BOB_MOVED)).await;
    assert_eq!(old, 0);
    assert!(unsent > 0);
}

async fn nothing_leaves_for_a_side_once_closed(media: Media) {
    let (after, _, unsent) = after_bob_is_stated(media, closed()).await;
    assert_eq!(after, 0);
    assert!(unsent > 0);
}

/// Bob's source is stated where it was learned: what changes is who he hears,
/// not where he is.
async fn a_statement_that_leaves_a_side_where_it_is_drops_nothing(media: Media) {
    let (after, old, unsent) = after_bob_is_stated(media, stated(BOB)).await;
    assert!(after > 0);
    assert_eq!((old, unsent), (after, 0));
}

/// The first of Alice's datagrams is read and not decided as Bob's side is
/// stated elsewhere, a command being unanswered: it goes where he is then, as
/// those behind it.
async fn a_datagram_in_hand_goes_to_where_the_side_is_moved(media: Media) {
    let hands = Hands::new(Ways { media, ..Ways::default() });
    let (a, _) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    for number in 0..3 {
        hands.put(a.rtp, ALICE, number);
    }
    hands.state(SESSION, Side::B, learned(BOB_MOVED)).await.unwrap();
    advance_settled(MS).await;
    let sent = hands.sent().into_iter().map(|sent| (sent.number, sent.to)).collect::<Vec<_>>();
    let moved: SocketAddr = BOB_MOVED.parse().unwrap();
    assert_eq!(sent, [(0, moved), (1, moved), (2, moved)]);
    hands.relay.close().await.unwrap();
}

/// A socket filled to its bound with the datagrams the kernel charges least,
/// and its side then stated elsewhere: all that waited is older.
#[tokio::test]
async fn a_full_socket_is_older_than_the_statement() {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    let at = |host| IpAddr::V4(Ipv4Addr::new(127, host, high, low.clamp(1, 254)));
    let config = RelayConfig::new(at(90), 21000, 2, Duration::from_secs(30)).unwrap();
    let (relay, _notices) = media_relay::spawn(Arc::new(MediaSockets), config);
    let alice = UdpSocket::bind((at(91), 0)).unwrap();
    let bob = UdpSocket::bind((at(92), 0)).unwrap();
    let port = relay.allocate(SESSION, Side::A).await.unwrap().rtp;
    relay.allocate(SESSION, Side::B).await.unwrap();
    for (side, party) in [(Side::A, &alice), (Side::B, &bob)] {
        let far = FarAddress::new(party.local_addr().unwrap());
        relay.expect_far(SESSION, side, far).await.unwrap();
    }
    for _ in 0..200 {
        alice.send_to(&[0x80; 20], (at(90), port)).unwrap();
    }
    let moved = FarAddress::new(SocketAddr::new(at(93), 9));
    relay.expect_far(SESSION, Side::A, moved).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let report = relay.query(SESSION).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap().counters;
    assert!(side_a.received.packets > 16, "{side_a:?}");
    assert_eq!(side_a.dropped_strict_source, 0);
    relay.close().await.unwrap();
}
