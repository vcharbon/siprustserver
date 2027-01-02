//! A session whose activity moved since its deadline was armed: its ports are
//! not read for a notice it does not raise.

use std::time::Duration;

use media_relay_core::{Notice, SessionId};
use sip_clock::testkit::advance_settled;

use crate::by_hand::{Hands, Ways};
use crate::keyring::{on_both, Media};
use crate::plain::{FIRST_PORT, INACTIVITY};

on_both!(what_waits_at_a_busy_session_is_read_at_its_true_deadline);

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.50:5004";
const MS: Duration = Duration::from_millis(1);
const A_SECOND: Duration = Duration::from_secs(1);

/// Bob is heard ten seconds in, and three datagrams of Alice's wait at a port
/// whose task does not take them: they wait past the deadline armed at the
/// opening, and are decided at the one Bob's moved it to, as activity of the
/// instant they arrived.
async fn what_waits_at_a_busy_session_is_read_at_its_true_deadline(media: Media) {
    let ways = Ways { media, dated: true, unawaited: Some(FIRST_PORT), ..Ways::default() };
    let mut hands = Hands::new(ways);
    let (a, b) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(10 * A_SECOND).await;
    hands.put(b.rtp, BOB, 7);
    advance_settled(INACTIVITY - 10 * A_SECOND - MS).await;
    for number in 0..3 {
        hands.put(a.rtp, ALICE, number);
    }
    advance_settled(MS).await;
    assert_eq!((hands.waiting(a.rtp), hands.sent().len()), (3, 1));

    advance_settled(10 * A_SECOND).await;
    let sent = hands.sent().into_iter().map(|sent| sent.number).collect::<Vec<_>>();
    assert_eq!(sent, [7, 0, 1, 2]);
    advance_settled(INACTIVITY - 10 * A_SECOND - 2 * MS).await;
    assert!(hands.notices.try_recv().is_err(), "what waited is activity");
    advance_settled(MS).await;
    let notice = hands.notices.try_recv().map(|notice| notice.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SESSION, idle_since: INACTIVITY - MS }));
    hands.relay.close().await.unwrap();
}
