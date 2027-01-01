//! What is at a port when a command or a notice comes to be taken: a command
//! queued acts before the datagram that arrives behind it, what waited before
//! a statement is taken under the address before it, and a datagram that waits
//! as a notice falls due is activity.

use std::future::{poll_fn, Future};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use media_relay_core::{FarAddress, Notice, SessionId, Side};
use sip_clock::testkit::advance_settled;

use crate::by_hand::{learned, Hands, Ways};
use crate::keyring::{on_both, Media};
use crate::plain::INACTIVITY;

on_both!(
    a_statement_queued_before_an_arrival_acts_before_it,
    a_statement_queued_before_an_arrival_left_unread_acts_before_it,
    an_undated_backlog_is_taken_before_the_statement_and_teaches_it_nothing,
    a_datagram_in_hand_goes_before_the_statement_and_those_behind_it,
    a_backlog_deeper_than_a_socket_is_older_than_the_statement,
    the_same_address_stated_again_leaves_a_stream_in_order,
    the_same_address_stated_again_leaves_a_dated_stream_in_order,
    a_datagram_in_hand_counts_before_the_notice_due,
    a_datagram_that_waits_at_its_port_counts_before_the_notice_due
);

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const ALICE_MOVED: &str = "192.0.2.11:49170";
/// Where Bob is stated first, and sends from.
const BOB: &str = "198.51.100.50:5004";
/// Where he is stated next, on the port he had, and where he sends from then.
const BOB_MOVED: &str = "198.51.100.9:5004";
const BOB_TRANSLATED: &str = "192.0.2.200:41000";
const MS: Duration = Duration::from_millis(1);

/// Poll `command` once, which queues it at the relay, run `then` with no task
/// of the relay run in between, and await the answer.
async fn queued_before<T>(command: impl Future<Output = T>, then: impl FnOnce()) -> T {
    let mut command = pin!(command);
    let answered = poll_fn(|cx| Poll::Ready(command.as_mut().poll(cx).is_ready())).await;
    assert!(!answered, "the relay has not run");
    then();
    command.await
}

async fn a_statement_queued_before_an_arrival_acts_before_it(media: Media) {
    let hands = Hands::new(Ways { media, dated: true, ..Ways::default() });
    let (a, _) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    let moved = FarAddress::new(ALICE_MOVED.parse().unwrap());
    queued_before(hands.state(SESSION, Side::A, moved), || {
        hands.put(a.rtp, ALICE_MOVED, 7);
    })
    .await
    .unwrap();
    advance_settled(MS).await;

    let report = hands.relay.query(SESSION).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap().counters;
    assert_eq!((side_a.received.packets, side_a.dropped_strict_source), (1, 0));
    assert_eq!(hands.sent().len(), 1);
    hands.relay.close().await.unwrap();
}

/// So it does when the datagram is at the port still, its port's task not
/// having read it, as the statement is taken.
async fn a_statement_queued_before_an_arrival_left_unread_acts_before_it(media: Media) {
    let port = crate::plain::FIRST_PORT;
    let hands = Hands::new(Ways { media, dated: true, unawaited: Some(port), ..Ways::default() });
    hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    let moved = FarAddress::new(ALICE_MOVED.parse().unwrap());
    queued_before(hands.state(SESSION, Side::A, moved), || {
        hands.put(port, ALICE_MOVED, 7);
    })
    .await
    .unwrap();
    advance_settled(MS).await;

    let report = hands.relay.query(SESSION).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap().counters;
    assert_eq!((side_a.received.packets, side_a.dropped_strict_source), (1, 0));
    hands.relay.close().await.unwrap();
}

/// The ports date nothing, as sockets do: what waits there when Bob is stated
/// elsewhere came from where he was, and goes to Alice.
async fn an_undated_backlog_is_taken_before_the_statement_and_teaches_it_nothing(media: Media) {
    let hands = Hands::new(Ways { media, send: MS, ..Ways::default() });
    let (_, b) = hands.call(SESSION, [ALICE, BOB]).await;
    for number in 0..20 {
        hands.put(b.rtp, BOB, number);
    }
    advance_settled(5 * MS).await;
    hands.state(SESSION, Side::B, learned(BOB_MOVED)).await.unwrap();
    advance_settled(100 * MS).await;
    for number in 20..30 {
        hands.put(b.rtp, BOB_TRANSLATED, number);
        advance_settled(20 * MS).await;
    }

    let report = hands.relay.query(SESSION).await.unwrap().unwrap();
    let side_b = report.side(Side::B).unwrap();
    assert_eq!(side_b.learned.rtp, Some(BOB_TRANSLATED.parse().unwrap()));
    assert_eq!(side_b.counters.dropped_strict_source, 0);
    let numbers: Vec<u32> = hands.sent().iter().map(|sent| sent.number).collect();
    assert_eq!(numbers, (0..30).collect::<Vec<u32>>());
    hands.relay.close().await.unwrap();
}

/// Alice's first datagram is read and not decided as the statement is taken,
/// a command being unanswered; the next two wait behind it.
async fn a_datagram_in_hand_goes_before_the_statement_and_those_behind_it(media: Media) {
    let hands = Hands::new(Ways { media, ..Ways::default() });
    let (a, _) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    for number in 0..3 {
        hands.put(a.rtp, ALICE, number);
    }
    let moved = FarAddress::new(ALICE_MOVED.parse().unwrap());
    hands.state(SESSION, Side::A, moved).await.unwrap();
    advance_settled(MS).await;

    let report = hands.relay.query(SESSION).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap().counters;
    assert_eq!((side_a.received.packets, side_a.dropped_strict_source), (3, 0));
    let numbers: Vec<u32> = hands.sent().iter().map(|sent| sent.number).collect();
    assert_eq!(numbers, [0, 1, 2]);
    hands.relay.close().await.unwrap();
}

/// On a network whose ports hold more than a socket does: all that waited is
/// older, and what is past a socket's hold is counted, not sent.
async fn a_backlog_deeper_than_a_socket_is_older_than_the_statement(media: Media) {
    let hands = Hands::new(Ways { media, ..Ways::default() });
    let (a, _) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    for number in 0..300 {
        hands.put(a.rtp, ALICE, number);
    }
    let moved = FarAddress::new(ALICE_MOVED.parse().unwrap());
    hands.state(SESSION, Side::A, moved).await.unwrap();
    advance_settled(MS).await;

    let report = hands.relay.query(SESSION).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap().counters;
    assert_eq!((side_a.received.packets, side_a.dropped_strict_source), (300, 0));
    let numbers: Vec<u32> = hands.sent().iter().map(|sent| sent.number).collect();
    assert_eq!(numbers, (0..128).collect::<Vec<u32>>());
    assert_eq!(hands.relay.status().await.unwrap().send_errors, 300 - 128);
    hands.relay.close().await.unwrap();
}

async fn the_same_address_again(media: Media, dated: bool) {
    let hands = Hands::new(Ways { media, dated, ..Ways::default() });
    let (a, _) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    for number in 0..50 {
        hands.put(a.rtp, ALICE, number);
    }
    let same = FarAddress::new(ALICE.parse().unwrap());
    hands.state(SESSION, Side::A, same).await.unwrap();
    for number in 50..100 {
        hands.put(a.rtp, ALICE, number);
    }
    advance_settled(MS).await;
    let numbers: Vec<u32> = hands.sent().iter().map(|sent| sent.number).collect();
    assert_eq!(numbers, (0..100).collect::<Vec<u32>>());
    hands.relay.close().await.unwrap();
}

async fn the_same_address_stated_again_leaves_a_stream_in_order(media: Media) {
    the_same_address_again(media, false).await;
}

async fn the_same_address_stated_again_leaves_a_dated_stream_in_order(media: Media) {
    the_same_address_again(media, true).await;
}

/// The datagram is read as the notice falls due and, a command being
/// unanswered, not decided yet.
async fn a_datagram_in_hand_counts_before_the_notice_due(media: Media) {
    let mut hands = Hands::new(Ways { media, ..Ways::default() });
    let (a, _) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(INACTIVITY - MS).await;
    hands.put(a.rtp, ALICE, 7);
    let relay = hands.relay.clone();
    let mut asked = pin!(relay.status());
    let answered = poll_fn(|cx| Poll::Ready(asked.as_mut().poll(cx).is_ready())).await;
    assert!(!answered, "the relay has not run");
    tokio::time::advance(MS).await;
    asked.await.unwrap();
    advance_settled(MS).await;

    assert_eq!(hands.sent().len(), 1);
    assert!(hands.notices.try_recv().is_err(), "the datagram is activity");
    hands.relay.close().await.unwrap();
}

/// The port gives nothing to who awaits it, so the datagram is there, unread,
/// when the notice falls due.
async fn a_datagram_that_waits_at_its_port_counts_before_the_notice_due(media: Media) {
    let port = crate::plain::FIRST_PORT;
    let ways = Ways { media, dated: true, unawaited: Some(port), ..Ways::default() };
    let mut hands = Hands::new(ways);
    let (a, _) = hands.call(SESSION, [ALICE, BOB]).await;
    assert_eq!(a.rtp, port);
    advance_settled(INACTIVITY - MS).await;
    hands.put(port, ALICE, 7);
    advance_settled(MS).await;

    assert!(hands.notices.try_recv().is_err(), "the datagram is activity");
    assert_eq!(hands.sent().len(), 1);
    advance_settled(INACTIVITY - 2 * MS).await;
    assert!(hands.notices.try_recv().is_err(), "none before its own inactivity");
    advance_settled(MS).await;
    let notice = hands.notices.try_recv().map(|notice| notice.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SESSION, idle_since: INACTIVITY - MS }));
    hands.relay.close().await.unwrap();
}
