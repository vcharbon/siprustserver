//! An inactivity notice that falls due with datagrams decided toward a secured
//! side and not sealed yet: it waits a second for them, once at each deadline.

use std::time::Duration;

use media_relay_core::{FarAddress, Notice, SessionId, Side};
use sip_clock::testkit::advance_settled;

use crate::by_hand::{Hands, Ways};
use crate::keyring::Media;
use crate::plain::{FIRST_PORT, INACTIVITY};

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.50:5004";
const MS: Duration = Duration::from_millis(1);
const A_SECOND: Duration = Duration::from_secs(1);

/// Alice's number 7 is sent on. Each that waits as the notice falls due, and a
/// second after, is far from it and from the other, so it is not sealed.
#[tokio::test(start_paused = true)]
async fn what_is_never_sealed_holds_a_notice_off_for_a_second() {
    let ways = Ways { dated: true, unawaited: Some(FIRST_PORT), ..Ways::default() };
    let mut hands = Hands::new(Ways { media: Media::Secured, ..ways });
    hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    hands.put(FIRST_PORT, ALICE, 7);
    advance_settled(MS).await;
    let alice = FarAddress::new(ALICE.parse().unwrap());
    hands.state(SESSION, Side::A, alice).await.unwrap();
    advance_settled(INACTIVITY - 2 * MS).await;
    assert_eq!(hands.sent().len(), 1);

    hands.put(FIRST_PORT, ALICE, 10_000);
    advance_settled(MS).await;
    hands.put(FIRST_PORT, ALICE, 20_000);
    advance_settled(A_SECOND - MS).await;
    assert!(hands.notices.try_recv().is_err(), "it waits for what is still to be sealed");
    advance_settled(MS).await;
    let notice = hands.notices.try_recv().map(|notice| notice.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SESSION, idle_since: MS }));
    assert_eq!(hands.sent().len(), 1);
    hands.relay.close().await.unwrap();
}

/// The notice held off is not raised, Bob being heard within the second. The
/// next to fall due waits for what is still to be sealed in its turn.
#[tokio::test(start_paused = true)]
async fn a_notice_is_held_off_again_once_activity_moved_its_deadline() {
    let ways = Ways { dated: true, unawaited: Some(FIRST_PORT), ..Ways::default() };
    let mut hands = Hands::new(Ways { media: Media::Secured, ..ways });
    let (_, b) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(MS).await;
    hands.put(FIRST_PORT, ALICE, 7);
    advance_settled(MS).await;
    let alice = FarAddress::new(ALICE.parse().unwrap());
    hands.state(SESSION, Side::A, alice).await.unwrap();
    advance_settled(INACTIVITY - 2 * MS).await;
    hands.put(FIRST_PORT, ALICE, 10_000);
    advance_settled(MS).await;
    hands.put(b.rtp, BOB, 0);
    let heard = INACTIVITY + MS;

    advance_settled(INACTIVITY - MS).await;
    assert!(hands.notices.try_recv().is_err(), "the session is active");
    hands.put(FIRST_PORT, ALICE, 20_000);
    advance_settled(A_SECOND).await;
    assert!(hands.notices.try_recv().is_err(), "it waits for what is still to be sealed");
    advance_settled(MS).await;
    let notice = hands.notices.try_recv().map(|notice| notice.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SESSION, idle_since: heard }));
    hands.relay.close().await.unwrap();
}
