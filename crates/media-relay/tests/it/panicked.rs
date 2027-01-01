//! A panic met while a session's datagram is handled ends that session, and
//! no other: its ports are free, its controller is told it is gone, and the
//! relay holds nothing of it.

use media_relay::ExpectFarFailure;
use media_relay_core::{ExpectFarError, FarAddress, Notice, Release, SessionId, Side};
use sip_clock::testkit::advance_settled;

use crate::keyring::{on_both, Media};
use crate::plain::{at, Costs, Plain, PAIRS, PTIME};

on_both!(a_panic_on_one_sessions_datagram_ends_that_session_alone);

const DOOMED: SessionId = SessionId(1);
const OTHER: SessionId = SessionId(2);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const CAROL: &str = "192.0.2.30:49170";
const DAVE: &str = "198.51.100.40:5004";

async fn a_panic_on_one_sessions_datagram_ends_that_session_alone(media: Media) {
    let panics_toward = Some(BOB.parse().unwrap());
    let mut scene = Plain::new(Costs { media, panics_toward, ..Costs::default() });
    let alice = scene.party(ALICE).await;
    let carol = scene.party(CAROL).await;
    let dave = scene.party(DAVE).await;
    let (a, b) = scene.call(DOOMED, "doomed", [ALICE, BOB]).await;
    let (other_a, other_b) = scene.call(OTHER, "other", [CAROL, DAVE]).await;

    for number in 0..10 {
        alice.send(number, at(a.rtp)).await;
        carol.send(number, at(other_a.rtp)).await;
        dave.send(number, at(other_b.rtp)).await;
        advance_settled(PTIME).await;
    }

    let numbers: Vec<u32> = (0..10).collect();
    assert_eq!(dave.heard(), numbers, "carol's media reaches dave after the panic");
    assert_eq!(carol.heard(), numbers, "and dave's reaches carol");

    let gone = scene.notices.try_recv().unwrap();
    assert_eq!(gone.notice, Notice::Gone { session: DOOMED });
    assert_eq!(gone.name.as_deref(), Some("doomed"));
    assert!(scene.notices.try_recv().is_err(), "one notice, however many datagrams follow");
    for port in [a.rtp, a.rtcp, b.rtp, b.rtcp] {
        assert!(scene.is_free(port).await, "port {port} is free on the network");
    }
    let far = FarAddress::new(ALICE.parse().unwrap());
    let late = scene.state(DOOMED, Side::A, far).await;
    assert_eq!(late, Err(ExpectFarFailure::Refused(ExpectFarError::NotHeld(DOOMED))));
    assert_eq!(scene.relay.release(DOOMED).await.unwrap(), Release::NotHeld);
    let counters = scene.relay.status().await.unwrap().counters;
    assert_eq!((counters.sessions, counters.free_pairs), (1, usize::from(PAIRS) - 2));
    let names = scene.relay.names().await.unwrap();
    assert_eq!((names.granted, names.released), (2, 1), "the ledger counts it released");

    assert!(matches!(scene.relay.release(OTHER).await.unwrap(), Release::Released(_)));
    scene.relay.close().await.unwrap();
}
