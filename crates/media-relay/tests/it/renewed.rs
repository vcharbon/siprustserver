//! The keys of a side drawn anew while its media crosses: nothing of the epoch
//! before leaves once the renewal is answered, and the other side keeps what it
//! has.

use std::num::NonZeroU16;
use std::time::Duration;

use media_relay_core::{FarAddress, SessionId, Side};
use sip_clock::testkit::{advance_settled, settle};
use srtp::Unprotector;

use crate::by_hand::{Handed, Hands, Ways};
use crate::keyring::{number_of, Media};

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.50:5004";
const MS: Duration = Duration::from_millis(1);
const SOURCES: NonZeroU16 = NonZeroU16::new(8).unwrap();

fn stated(party: &str) -> FarAddress {
    FarAddress::new(party.parse().unwrap())
}

fn secured() -> Ways {
    Ways { media: Media::Secured, ..Ways::default() }
}

/// The numbers of `handed` that `opens` opens.
fn opened_by(opens: &mut Unprotector, handed: &[Handed]) -> Vec<u32> {
    let opened = handed.iter().filter_map(|handed| {
        let mut buffer = handed.bytes.clone();
        opens.unprotect_rtp(&mut buffer).ok().map(number_of)
    });
    opened.collect()
}

/// Sixty datagrams of Alice's are decided by a statement of her side, and wait
/// to be sent to Bob as his side is renewed.
#[tokio::test(start_paused = true)]
async fn what_waits_to_be_sent_goes_with_the_keys_it_was_decided_under() {
    let hands = Hands::new(secured());
    let (a, b) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    for number in 0..60 {
        hands.put(a.rtp, ALICE, number);
    }
    hands.state(SESSION, Side::A, stated(ALICE)).await.unwrap();
    hands.keys.renew(&hands.relay, SESSION, Side::B).await;
    let before = hands.handed().len();
    assert!(before < 60, "some wait still");
    advance_settled(5 * MS).await;
    assert_eq!(hands.handed().len(), before, "nothing leaves once the renewal is answered");
    let unsent = hands.relay.status().await.unwrap().send_errors;
    assert_eq!(u64::try_from(before).unwrap() + unsent, 60, "each is sent or counted");

    hands.key(SESSION, Side::B, b);
    hands.state(SESSION, Side::B, stated(BOB)).await.unwrap();
    advance_settled(5 * MS).await;
    hands.put(a.rtp, ALICE, 60);
    advance_settled(5 * MS).await;
    let after: Vec<u32> = hands.sent().iter().skip(before).map(|sent| sent.number).collect();
    assert_eq!(after, [60], "the next alone, which Bob opens");
    hands.relay.close().await.unwrap();
}

/// A relay that takes 5 ms a send, renewed again and again as Alice speaks.
#[tokio::test(start_paused = true)]
async fn nothing_is_handed_to_the_network_under_a_key_renewed() {
    let hands = Hands::new(Ways { send: 5 * MS, ..secured() });
    let (a, b) = hands.call(SESSION, [ALICE, BOB]).await;
    let (mut number, mut crossed) = (0, 0);
    for round in 0..40 {
        let [ours, _] = hands.keys.keys(SESSION, Side::B).unwrap();
        for _ in 0..4 {
            hands.put(a.rtp, ALICE, number);
            number += 1;
            advance_settled(MS * (round % 4)).await;
        }
        if round % 2 == 0 {
            hands.state(SESSION, Side::A, stated(ALICE)).await.unwrap();
        }
        hands.keys.renew(&hands.relay, SESSION, Side::B).await;
        let at_once = hands.handed().len();
        hands.state(SESSION, Side::B, stated(BOB)).await.unwrap();
        hands.key(SESSION, Side::B, b);
        for _ in 0..3 {
            hands.put(a.rtp, ALICE, number);
            number += 1;
            advance_settled(6 * MS).await;
        }
        let handed = hands.handed();
        let former = opened_by(&mut Unprotector::new(ours, SOURCES), &handed[at_once..]);
        assert!(former.is_empty(), "round {round}: {former:?} left under the key before");
        let [ours, _] = hands.keys.keys(SESSION, Side::B).unwrap();
        crossed += opened_by(&mut Unprotector::new(ours, SOURCES), &handed[at_once..]).len();
    }
    assert!(crossed >= 120, "{crossed} crossed under the keys renewed");
    hands.relay.close().await.unwrap();
}

/// Bob's datagrams are unread at his port, as those of a socket are, when his
/// side is renewed.
#[tokio::test(start_paused = true)]
async fn what_waited_at_a_sides_port_is_opened_by_the_keys_it_was_sent_under() {
    let hands = Hands::new(secured());
    let (_, b) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    for number in 0..20 {
        hands.put(b.rtp, BOB, number);
    }
    hands.keys.renew(&hands.relay, SESSION, Side::B).await;
    advance_settled(5 * MS).await;
    let numbers: Vec<u32> = hands.sent().iter().map(|sent| sent.number).collect();
    assert_eq!(numbers, (0..20).collect::<Vec<u32>>());

    hands.put(b.rtp, BOB, 20);
    settle().await;
    let report = hands.relay.query(SESSION).await.unwrap().unwrap();
    let side_b = report.side(Side::B).unwrap().counters;
    assert_eq!((side_b.received.packets, side_b.dropped_not_stated), (20, 1), "and then no one");
    hands.relay.close().await.unwrap();
}

/// Alice's side is told nothing of it: she is heard and answered under the keys
/// she has, her numbers going on.
#[tokio::test(start_paused = true)]
async fn the_other_side_keeps_its_keys() {
    let hands = Hands::new(secured());
    let (a, b) = hands.call(SESSION, [ALICE, BOB]).await;
    for number in 0..10 {
        hands.put(a.rtp, ALICE, number);
        hands.put(b.rtp, BOB, 100 + number);
    }
    advance_settled(MS).await;
    hands.keys.renew(&hands.relay, SESSION, Side::B).await;
    hands.state(SESSION, Side::B, stated(BOB)).await.unwrap();
    hands.key(SESSION, Side::B, b);
    for number in 10..20 {
        hands.put(a.rtp, ALICE, number);
        hands.put(b.rtp, BOB, 100 + number);
    }
    advance_settled(MS).await;
    let sent = hands.sent();
    let of = |port| sent.iter().filter(move |sent| sent.from == port).map(|sent| sent.number);
    assert_eq!(of(b.rtp).collect::<Vec<_>>(), (0..20).collect::<Vec<u32>>());
    assert_eq!(of(a.rtp).collect::<Vec<_>>(), (100..120).collect::<Vec<u32>>());
    hands.relay.close().await.unwrap();
}
