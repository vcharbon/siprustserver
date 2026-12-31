//! The notices a controller does not read are bounded by the range, and no
//! notice of a session gone is lost: a relay with no room for one opens no
//! session.

use media_relay::AllocateFailure;
use media_relay_core::{Notice, SessionId, Side};
use sip_clock::testkit::advance_settled;

use crate::plain::{Costs, Plain, INACTIVITY, PAIRS};

const UNREAD_MAX: u64 = 2 * PAIRS as u64;

#[tokio::test(start_paused = true)]
async fn sessions_gone_unread_stop_the_openings_and_are_all_told() {
    let mut scene = Plain::new(Costs::default());
    for id in 0..UNREAD_MAX {
        scene.relay.allocate(SessionId(id), Side::A).await.unwrap();
        assert!(scene.relay.expire(SessionId(id)).await.unwrap());
    }
    let late = SessionId(UNREAD_MAX);
    let refused = scene.relay.allocate(late, Side::A).await;
    assert!(matches!(refused, Err(AllocateFailure::NoticesUnread)), "{refused:?}");

    let first = scene.notices.try_recv().unwrap();
    assert_eq!(first.notice, Notice::Gone { session: SessionId(0) });
    scene.relay.allocate(late, Side::A).await.unwrap();
    assert!(scene.relay.expire(late).await.unwrap());
    for id in 1..=UNREAD_MAX {
        let notice = scene.notices.try_recv().unwrap().notice;
        assert_eq!(notice, Notice::Gone { session: SessionId(id) });
    }
    assert!(scene.notices.try_recv().is_err());
    scene.relay.close().await.unwrap();
}

/// Every pair's session idle and released, its notice unread: the notice of
/// one more is dropped, and that session is told gone all the same.
#[tokio::test(start_paused = true)]
async fn an_inactivity_notice_past_the_bound_is_dropped_and_counted() {
    let mut scene = Plain::new(Costs::default());
    let pairs = u64::from(PAIRS);
    for id in 0..pairs {
        scene.relay.allocate(SessionId(id), Side::A).await.unwrap();
    }
    advance_settled(INACTIVITY).await;
    for id in 0..pairs {
        scene.relay.release(SessionId(id)).await.unwrap();
    }
    assert_eq!(scene.relay.status().await.unwrap().notices_dropped, 0);

    let last = SessionId(pairs);
    scene.relay.allocate(last, Side::A).await.unwrap();
    advance_settled(INACTIVITY).await;
    assert_eq!(scene.relay.status().await.unwrap().notices_dropped, 1);
    assert!(scene.relay.query(last).await.unwrap().unwrap().notified);
    assert!(scene.relay.expire(last).await.unwrap());
    for id in 0..pairs {
        let notice = scene.notices.try_recv().unwrap().notice;
        assert!(matches!(notice, Notice::Inactive { session, .. } if session == SessionId(id)));
    }
    let gone = scene.notices.try_recv().unwrap().notice;
    assert_eq!(gone, Notice::Gone { session: last });
    scene.relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_controller_that_dropped_the_notices_is_refused_nothing() {
    let Plain { relay, notices, .. } = Plain::new(Costs::default());
    drop(notices);
    for id in 0..=UNREAD_MAX {
        relay.allocate(SessionId(id), Side::A).await.unwrap();
        assert!(relay.expire(SessionId(id)).await.unwrap());
    }
    assert_eq!(relay.status().await.unwrap().counters.free_pairs, usize::from(PAIRS));
    relay.close().await.unwrap();
}
