//! What a port that fails costs: one that receives no more ends its session,
//! and a refusal that is not about the port is not tried on every pair.

use std::sync::atomic::Ordering;

use media_relay::AllocateFailure;
use media_relay_core::{Notice, SessionId, Side};
use sip_clock::testkit::advance_settled;

use crate::keyring::{on_both, Media};
use crate::plain::{at, Costs, Plain, FIRST_PORT, PTIME};

on_both!(a_port_that_receives_no_more_ends_its_session_alone);

const DEAF: SessionId = SessionId(1);
const OTHER: SessionId = SessionId(2);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const CAROL: &str = "192.0.2.30:49170";
const DAVE: &str = "198.51.100.40:5004";

async fn a_port_that_receives_no_more_ends_its_session_alone(media: Media) {
    let mut scene = Plain::new(Costs { media, deaf: Some(FIRST_PORT), ..Costs::default() });
    let alice = scene.party(ALICE).await;
    let carol = scene.party(CAROL).await;
    let dave = scene.party(DAVE).await;
    let (a, b) = scene.call(DEAF, "deaf", [ALICE, BOB]).await;
    let (other, _) = scene.call(OTHER, "other", [CAROL, DAVE]).await;
    for number in 0..3 {
        alice.send(number, at(a.rtp)).await;
        carol.send(number, at(other.rtp)).await;
        advance_settled(PTIME).await;
    }

    let gone = scene.notices.try_recv().map(|gone| gone.notice);
    assert_eq!(gone, Ok(Notice::Gone { session: DEAF }));
    assert!(scene.is_free(a.rtp).await && scene.is_free(b.rtp).await);
    let status = scene.relay.status().await.unwrap();
    assert_eq!((status.panics, status.counters.sessions), (1, 1), "it is counted");
    assert_eq!(dave.heard(), [0, 1, 2]);
    scene.relay.release(OTHER).await.unwrap();
    scene.relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_refusal_not_about_the_port_is_answered_at_the_first_bind() {
    let scene = Plain::new(Costs { refuses_binds: true, ..Costs::default() });
    let refused = scene.relay.allocate(DEAF, Side::A).await;
    assert!(matches!(refused, Err(AllocateFailure::Bind(_))), "{refused:?}");
    assert_eq!(scene.binds.load(Ordering::SeqCst), 1);
    scene.relay.close().await.unwrap();
}
