//! A read that panics ends its port's session, on an owner of its own thread
//! too and where a statement makes the read, and leaves the owner's other
//! ports served.

use std::time::Duration;

use media_relay_core::{FarAddress, Notice, SessionId, Side};

use crate::by_hand::{Hands, Ways};
use crate::keyring::{on_both, Media};
use crate::plain::FIRST_PORT;

on_both!(
    a_port_task_that_panics_leaves_its_owners_other_ports_served,
    a_statement_whose_read_panics_ends_its_session_alone,
);
on_both!(
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    so_it_does_on_an_owner_of_its_own_thread
);

const DOOMED: SessionId = SessionId(1);
const OTHER: SessionId = SessionId(2);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const CAROL: &str = "192.0.2.30:49170";
const DAVE: &str = "198.51.100.40:5004";

/// One port of an owner panics; those of another session carry on.
async fn a_port_panics_beside_others(media: Media) {
    let mut hands = Hands::new(Ways { media, panics_reading: Some(FIRST_PORT), ..Ways::default() });
    let (a, _) = hands.call(DOOMED, [ALICE, BOB]).await;
    let (other_a, other_b) = hands.call(OTHER, [CAROL, DAVE]).await;
    hands.put(a.rtp, ALICE, 0);
    let gone = tokio::time::timeout(Duration::from_secs(5), hands.notices.recv()).await;
    assert_eq!(gone.unwrap().unwrap().notice, Notice::Gone { session: DOOMED });

    for number in 1..=50 {
        hands.put(other_a.rtp, CAROL, number);
        hands.put(other_b.rtp, DAVE, 100 + number);
    }
    let all = async {
        while hands.sent().len() < 100 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), all).await.expect("the other ports are served");
    let status = hands.relay.status().await.unwrap();
    assert_eq!((status.panics, status.counters.sessions), (1, 1));
    hands.relay.close().await.unwrap();
}

async fn a_port_task_that_panics_leaves_its_owners_other_ports_served(media: Media) {
    a_port_panics_beside_others(media).await;
}

async fn so_it_does_on_an_owner_of_its_own_thread(media: Media) {
    a_port_panics_beside_others(media).await;
}

/// The port gives nothing to its task, so the statement reads what waits.
async fn a_statement_whose_read_panics_ends_its_session_alone(media: Media) {
    let port = Some(FIRST_PORT);
    let ways = Ways { media, unawaited: port, panics_reading: port, ..Ways::default() };
    let mut hands = Hands::new(ways);
    let (a, _) = hands.call(DOOMED, [ALICE, BOB]).await;
    let (other_a, _) = hands.call(OTHER, [CAROL, DAVE]).await;
    hands.put(a.rtp, ALICE, 0);
    let stated = hands.state(DOOMED, Side::A, FarAddress::new(CAROL.parse().unwrap())).await;
    assert!(stated.is_err(), "{stated:?}");
    let gone = tokio::time::timeout(Duration::from_secs(5), hands.notices.recv()).await;
    assert_eq!(gone.unwrap().unwrap().notice, Notice::Gone { session: DOOMED });

    hands.put(other_a.rtp, CAROL, 1);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(hands.sent().len(), 1);
    let status = hands.relay.status().await.unwrap();
    assert_eq!((status.panics, status.counters.sessions), (1, 1));
    hands.relay.close().await.unwrap();
}
