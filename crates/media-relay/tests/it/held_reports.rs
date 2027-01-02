//! Reports on the port a party shares between speech and reports (RFC 5761),
//! the one thing a held side is sent there: none leaves for an address the
//! party was taken from.

use std::time::Duration;

use media_relay_core::{Direction, FarAddress, SessionId, Side};
use sip_clock::testkit::advance_settled;

use crate::by_hand::{Hands, Ways};
use crate::door::PartyContexts;
use crate::keyring::Media;

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const MOVED: &str = "192.0.2.99:49170";
const BOB: &str = "198.51.100.50:5004";
const MS: Duration = Duration::from_millis(1);

/// A party on hold at `at`, one port for speech and reports.
fn held(at: &str) -> FarAddress {
    let at = at.parse().unwrap();
    FarAddress { rtcp: Some(at), ..FarAddress::new(at) }.with_direction(Direction::SendOnly)
}

/// Twenty of Bob's reports wait to leave for Alice, on hold, as her side is
/// stated as `to`: those that leave for where she was once that is answered.
async fn reports_sent_to_where_she_was(to: FarAddress) -> usize {
    let hands = Hands::new(Ways { media: Media::Secured, send: 5 * MS, ..Ways::default() });
    let (_, b) = hands.call(SESSION, [ALICE, BOB]).await;
    hands.state(SESSION, Side::A, held(ALICE)).await.unwrap();
    let bob = FarAddress::new(BOB.parse().unwrap());
    hands.state(SESSION, Side::B, bob).await.unwrap();
    advance_settled(MS).await;
    let mut contexts = PartyContexts::new(hands.keys.keys(SESSION, Side::B).unwrap());
    for n in 0..20_u8 {
        let mut report = vec![0x81, 201, 0, 7, 0, 0, 0, 9];
        report.extend([n; 24]);
        hands.put_bytes(b.rtp, BOB, contexts.sealed(&report).unwrap());
    }
    hands.state(SESSION, Side::B, bob.with_direction(Direction::RecvOnly)).await.unwrap();
    hands.state(SESSION, Side::A, to).await.unwrap();
    let answered = hands.handed().len();
    advance_settled(500 * MS).await;
    let sent = hands.sent();
    let all = u64::try_from(sent.len()).unwrap() + hands.relay.status().await.unwrap().send_errors;
    assert_eq!(all, 20, "each is sent or counted");
    hands.relay.close().await.unwrap();
    sent.iter().skip(answered).filter(|sent| sent.to == ALICE.parse().unwrap()).count()
}

#[tokio::test(start_paused = true)]
async fn no_report_leaves_for_the_address_a_held_party_moved_from() {
    assert_eq!(reports_sent_to_where_she_was(held(MOVED)).await, 0);
}

#[tokio::test(start_paused = true)]
async fn no_report_leaves_for_a_held_party_once_closed() {
    let closed = FarAddress { rtcp: None, ..FarAddress::new("0.0.0.0:9".parse().unwrap()) };
    let closed = closed.with_direction(Direction::Inactive);
    assert_eq!(reports_sent_to_where_she_was(closed).await, 0);
}
