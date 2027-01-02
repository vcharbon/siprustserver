//! Speech decided before its party is put on hold and not sent yet: none of it
//! leaves once the hold is answered.

use std::time::Duration;

use media_relay_core::{Direction, FarAddress, SessionId, Side};
use sip_clock::testkit::advance_settled;

use crate::by_hand::{Hands, Ways};
use crate::keyring::{on_both, Media};

on_both!(no_speech_leaves_for_a_party_once_on_hold);

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.50:5004";
const MS: Duration = Duration::from_millis(1);
const PUT: u32 = 20;

fn stated(party: &str) -> FarAddress {
    FarAddress::new(party.parse().unwrap())
}

/// Bob's datagrams are decided by a statement of his side, which changes
/// nothing, and wait behind a send of 5 ms as Alice's is stated on hold, at the
/// address she has.
async fn no_speech_leaves_for_a_party_once_on_hold(media: Media) {
    let hands = Hands::new(Ways { media, send: 5 * MS, ..Ways::default() });
    let (_, b) = hands.call(SESSION, [ALICE, BOB]).await;
    hands.state(SESSION, Side::B, stated(BOB)).await.unwrap();
    advance_settled(MS).await;
    for number in 0..PUT {
        hands.put(b.rtp, BOB, number);
    }
    hands.state(SESSION, Side::B, stated(BOB)).await.unwrap();
    assert_eq!(hands.waiting(b.rtp), 0, "each is decided");
    let held = stated(ALICE).with_direction(Direction::SendOnly);
    hands.state(SESSION, Side::A, held).await.unwrap();
    let answered = hands.handed().len();
    advance_settled(500 * MS).await;

    assert_eq!(hands.handed().len(), answered, "none leaves once the hold is answered");
    let unsent = hands.relay.status().await.unwrap().send_errors;
    assert!(unsent > 0, "some waited");
    let sent = u64::try_from(hands.sent().len()).unwrap();
    assert_eq!(sent + unsent, u64::from(PUT), "each is sent or counted");
    hands.relay.close().await.unwrap();
}
