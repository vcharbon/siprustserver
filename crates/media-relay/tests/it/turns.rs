//! What a busy port leaves the others, and where its surplus waits: at the
//! port itself, unread.

use std::time::Duration;

use media_relay_core::{FarAddress, SessionId, Side};
use sip_clock::testkit::{advance_settled, settle};

use crate::by_hand::{Hands, Ways};
use crate::keyring::{numbered, on_both, Media};

on_both!(
    a_busy_port_holds_its_owners_other_ports_back_by_a_bounded_turn,
    a_port_is_read_no_faster_than_its_datagrams_are_sent,
    a_statement_on_a_busy_port_holds_the_other_ports_back_by_a_bounded_turn,
    what_a_release_leaves_unsent_is_counted
);

const BUSY: SessionId = SessionId(1);
const QUIET: SessionId = SessionId(2);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const CAROL: &str = "192.0.2.30:49170";
const DAVE: &str = "198.51.100.40:5004";
const MS: Duration = Duration::from_millis(1);
/// The most of one port's datagrams that go before another port's.
const TURN_AT_MOST: usize = 32;

async fn a_busy_port_holds_its_owners_other_ports_back_by_a_bounded_turn(media: Media) {
    let hands = Hands::new(Ways { media, ..Ways::default() });
    let (busy, _) = hands.call(BUSY, [ALICE, BOB]).await;
    let (quiet, _) = hands.call(QUIET, [CAROL, DAVE]).await;
    advance_settled(MS).await;
    for number in 0..1000 {
        hands.put(busy.rtp, ALICE, number);
    }
    hands.put(quiet.rtp, CAROL, 1000);
    advance_settled(MS).await;

    let sent = hands.sent();
    assert_eq!(sent.len(), 1001);
    let before = sent.iter().position(|sent| sent.number == 1000).unwrap();
    assert!(before <= TURN_AT_MOST, "{before} datagrams of the busy port went first");
    hands.relay.close().await.unwrap();
}

/// Datagrams no key authenticates, which the relay reads and drops.
#[tokio::test(start_paused = true)]
async fn forgeries_hold_the_other_ports_back_by_no_more_than_a_turn() {
    let hands = Hands::new(Ways { media: Media::Secured, ..Ways::default() });
    let (busy, _) = hands.call(BUSY, [ALICE, BOB]).await;
    let (quiet, _) = hands.call(QUIET, [CAROL, DAVE]).await;
    advance_settled(MS).await;
    for number in 0..1000 {
        hands.put_bytes(busy.rtp, ALICE, numbered(number, 182));
    }
    hands.put(quiet.rtp, CAROL, 1000);
    advance_settled(MS).await;

    let before = hands.read_from().iter().position(|port| *port == quiet.rtp).unwrap();
    assert!(before <= TURN_AT_MOST, "{before} forgeries were read first");
    assert_eq!(hands.sent().iter().map(|sent| sent.number).collect::<Vec<_>>(), [1000]);
    let report = hands.relay.query(BUSY).await.unwrap().unwrap();
    assert_eq!(report.side(Side::A).unwrap().counters.dropped_not_authentic, 1000);
    hands.relay.close().await.unwrap();
}

/// A relay that sends one datagram a millisecond has read one at a time: the
/// other ninety-nine wait where they arrived.
async fn a_port_is_read_no_faster_than_its_datagrams_are_sent(media: Media) {
    let hands = Hands::new(Ways { media, send: MS, ..Ways::default() });
    let (a, _) = hands.call(BUSY, [ALICE, BOB]).await;
    advance_settled(MS).await;
    for number in 0..100 {
        hands.put(a.rtp, ALICE, number);
    }
    settle().await;
    assert_eq!(hands.waiting(a.rtp), 99);
    advance_settled(200 * MS).await;
    assert_eq!(hands.sent().len(), 100);
    let report = hands.relay.query(BUSY).await.unwrap().unwrap();
    assert_eq!(report.side(Side::A).unwrap().counters.received.packets, 100);
    hands.relay.close().await.unwrap();
}

/// The backlog a statement takes leaves in its port's turns, in its order.
async fn a_statement_on_a_busy_port_holds_the_other_ports_back_by_a_bounded_turn(media: Media) {
    let hands = Hands::new(Ways { media, ..Ways::default() });
    let (busy, _) = hands.call(BUSY, [ALICE, BOB]).await;
    let (quiet, _) = hands.call(QUIET, [CAROL, DAVE]).await;
    advance_settled(MS).await;
    for number in 0..120 {
        hands.put(busy.rtp, ALICE, number);
    }
    hands.put(quiet.rtp, CAROL, 1000);
    let moved = FarAddress::new("192.0.2.11:49170".parse().unwrap());
    hands.state(BUSY, Side::A, moved).await.unwrap();
    advance_settled(MS).await;

    let numbers: Vec<u32> = hands.sent().iter().map(|sent| sent.number).collect();
    let before = numbers.iter().position(|number| *number == 1000).unwrap();
    assert!(before <= TURN_AT_MOST, "{before} datagrams of the busy port went first");
    let busy: Vec<u32> = numbers.into_iter().filter(|number| *number < 1000).collect();
    assert_eq!(busy, (0..120).collect::<Vec<u32>>());
    hands.relay.close().await.unwrap();
}

/// Ten datagrams are decided as the statement is taken, and leave one a
/// millisecond: the release sends the one on its way, and counts the others.
async fn what_a_release_leaves_unsent_is_counted(media: Media) {
    let hands = Hands::new(Ways { media, send: MS, ..Ways::default() });
    let (a, _) = hands.call(BUSY, [ALICE, BOB]).await;
    advance_settled(MS).await;
    for number in 0..10 {
        hands.put(a.rtp, ALICE, number);
    }
    let same = FarAddress::new(ALICE.parse().unwrap());
    hands.state(BUSY, Side::A, same).await.unwrap();
    settle().await;
    hands.relay.release(BUSY).await.unwrap();

    let status = hands.relay.status().await.unwrap();
    assert_eq!((hands.sent().len(), status.send_errors, status.stale_arrivals), (1, 9, 0));
    hands.relay.close().await.unwrap();
}
