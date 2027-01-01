//! What one session does, or has done to it, holds no other session's media:
//! a party that floods its port, and a bind the network takes its time over.

use std::time::Duration;

use media_relay_core::{SessionId, Side};
use sip_clock::testkit::advance_settled;
use tokio::time::Instant;

use crate::keyring::{on_both, Media};
use crate::plain::{at, Costs, Plain, FIRST_PORT, PTIME};

on_both!(
    a_flooded_session_neither_loses_nor_delays_another_sessions_media,
    a_bind_that_takes_its_time_delays_no_sessions_media
);

const FLOODED: SessionId = SessionId(1);
const QUIET: SessionId = SessionId(2);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const CAROL: &str = "192.0.2.30:49170";
const DAVE: &str = "198.51.100.40:5004";
const MS: Duration = Duration::from_millis(1);

/// The relay sends one datagram a millisecond at most, and Alice alone sends
/// it three: her surplus is hers to lose. Carol's stream crosses whole, each
/// datagram within a packet time.
async fn a_flooded_session_neither_loses_nor_delays_another_sessions_media(media: Media) {
    let scene = Plain::new(Costs { media, send: MS, ..Costs::default() });
    let alice = scene.party(ALICE).await;
    let _bob = scene.party(BOB).await;
    let carol = scene.party(CAROL).await;
    let dave = scene.party(DAVE).await;
    let (flooded, _) = scene.call(FLOODED, "flooded", [ALICE, BOB]).await;
    let (quiet, _) = scene.call(QUIET, "quiet", [CAROL, DAVE]).await;

    let mut sent = Vec::new();
    for ms in 0..2000 {
        for copy in 0..3 {
            alice.send(ms * 3 + copy, at(flooded.rtp)).await;
        }
        if ms % 20 == 0 {
            sent.push(Instant::now());
            carol.send(ms / 20, at(quiet.rtp)).await;
        }
        advance_settled(MS).await;
    }
    advance_settled(Duration::from_secs(3)).await;

    let worst = dave.worst_delay(&sent);
    assert!(worst <= PTIME, "a datagram of carol's took {worst:?} to reach dave");
    let numbers: Vec<u32> = (0..100).collect();
    assert_eq!(dave.heard(), numbers, "every datagram of carol's, in order");

    scene.relay.release(FLOODED).await.unwrap();
    scene.relay.release(QUIET).await.unwrap();
    scene.relay.close().await.unwrap();
}

async fn a_bind_that_takes_its_time_delays_no_sessions_media(media: Media) {
    let slow = FIRST_PORT + 4;
    let scene = Plain::new(Costs { media, bind: Some((slow, 500 * MS)), ..Costs::default() });
    let carol = scene.party(CAROL).await;
    let dave = scene.party(DAVE).await;
    let (quiet, _) = scene.call(QUIET, "quiet", [CAROL, DAVE]).await;

    let relay = scene.relay.clone();
    let opening = tokio::spawn(async move { relay.open(SessionId(3), "slow", Side::A).await });
    let mut sent = Vec::new();
    for number in 0..50 {
        sent.push(Instant::now());
        carol.send(number, at(quiet.rtp)).await;
        advance_settled(PTIME).await;
    }

    let worst = dave.worst_delay(&sent);
    assert!(worst <= PTIME, "a datagram of carol's took {worst:?} to reach dave");
    assert_eq!(dave.heard().len(), 50, "every datagram of carol's");
    assert_eq!(opening.await.unwrap().unwrap().rtp, slow, "the slow bind is granted");

    scene.relay.release(SessionId(3)).await.unwrap();
    scene.relay.release(QUIET).await.unwrap();
    scene.relay.close().await.unwrap();
}
