//! A panic met while a session's port is bound or read ends that session, as
//! one met while its datagram is sent, and is counted.

use media_relay::AllocateFailure;
use media_relay_core::{Notice, SessionId, Side};
use sip_clock::testkit::advance_settled;

use crate::keyring::{on_both, Media};
use crate::plain::{at, Costs, Plain, FIRST_PORT, PAIRS, PTIME};

on_both!(a_read_that_panics_ends_its_session_alone);

const DOOMED: SessionId = SessionId(1);
const OTHER: SessionId = SessionId(2);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const CAROL: &str = "192.0.2.30:49170";
const DAVE: &str = "198.51.100.40:5004";

#[tokio::test(start_paused = true)]
async fn a_bind_that_panics_ends_its_session_and_the_next_sides_take_other_pairs() {
    let panics_binding = Some(FIRST_PORT + 3);
    let mut scene = Plain::new(Costs { panics_binding, ..Costs::default() });
    let a = scene.relay.open(DOOMED, "doomed", Side::A).await.unwrap();
    let b = scene.relay.open(DOOMED, "doomed", Side::B).await;
    assert!(matches!(b, Err(AllocateFailure::Gone)), "{b:?}");

    let gone = scene.notices.try_recv().unwrap();
    assert_eq!(
        (gone.notice, gone.name.as_deref()),
        (Notice::Gone { session: DOOMED }, Some("doomed"))
    );
    for port in [a.rtp, a.rtcp, FIRST_PORT + 2, FIRST_PORT + 3] {
        assert!(scene.is_free(port).await, "port {port} is free on the network");
    }
    let status = scene.relay.status().await.unwrap();
    assert_eq!((status.panics, status.counters.sessions), (1, 0));
    assert_eq!(status.counters.free_pairs, usize::from(PAIRS));

    let (next_a, next_b) = scene.call(OTHER, "other", [CAROL, DAVE]).await;
    assert_eq!((next_a.rtp, next_b.rtp), (FIRST_PORT + 4, FIRST_PORT + 6));
    scene.relay.release(OTHER).await.unwrap();
    scene.relay.close().await.unwrap();
}

async fn a_read_that_panics_ends_its_session_alone(media: Media) {
    let panics_reading = Some(FIRST_PORT);
    let mut scene = Plain::new(Costs { media, panics_reading, ..Costs::default() });
    let alice = scene.party(ALICE).await;
    let carol = scene.party(CAROL).await;
    let dave = scene.party(DAVE).await;
    let (a, b) = scene.call(DOOMED, "doomed", [ALICE, BOB]).await;
    let (other, _) = scene.call(OTHER, "other", [CAROL, DAVE]).await;

    for number in 0..3 {
        alice.send(number, at(a.rtp)).await;
        carol.send(number, at(other.rtp)).await;
        advance_settled(PTIME).await;
    }
    assert_eq!(dave.heard(), [0, 1, 2]);
    let gone = scene.notices.try_recv().unwrap();
    assert_eq!(gone.notice, Notice::Gone { session: DOOMED });
    assert!(scene.is_free(a.rtp).await && scene.is_free(b.rtp).await);
    let status = scene.relay.status().await.unwrap();
    assert_eq!((status.panics, status.counters.sessions), (1, 1));
    scene.relay.release(OTHER).await.unwrap();
    scene.relay.close().await.unwrap();
}
