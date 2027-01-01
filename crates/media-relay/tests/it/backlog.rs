//! A datagram that waits at its port is taken as of the instant it arrived:
//! one older than a statement teaches a learned side nothing, and activity is
//! dated by it.

use std::time::Duration;

use media_relay_core::{FarAddress, SessionId, Side, Source};
use sip_clock::testkit::advance_settled;
use tokio::time::Instant;

use crate::keyring::{on_both, Media};
use crate::plain::{at, Costs, Plain, PTIME};

on_both!(
    a_backlog_older_than_a_statement_teaches_nothing,
    activity_is_dated_by_the_arrival_and_not_by_the_wait
);

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
/// Where Bob is stated first.
const BOB: &str = "198.51.100.50:5004";
/// Where he is stated next, on the port he had, and where he sends from then.
const BOB_MOVED: &str = "198.51.100.9:5004";
const BOB_TRANSLATED: &str = "192.0.2.200:41000";
const MS: Duration = Duration::from_millis(1);
/// One hop of the fabric.
const HOP: Duration = MS;

/// Twenty datagrams wait at side B when Bob is stated elsewhere: their source
/// ranks nearer the new address than the one he sends from.
async fn a_backlog_older_than_a_statement_teaches_nothing(media: Media) {
    let scene = Plain::new(Costs { media, send: MS, ..Costs::default() });
    let _alice = scene.party(ALICE).await;
    let before = scene.party(BOB).await;
    let after = scene.party_behind(BOB_TRANSLATED, BOB_MOVED).await;
    let (_, b) = scene.call(SESSION, "moved", [ALICE, BOB]).await;
    for number in 0..20 {
        before.send(number, at(b.rtp)).await;
    }
    advance_settled(5 * MS).await;
    let moved = FarAddress::new(BOB_MOVED.parse().unwrap()).with_source(Source::Learned);
    scene.state(SESSION, Side::B, moved).await.unwrap();
    advance_settled(100 * MS).await;
    for number in 20..220 {
        after.send(number, at(b.rtp)).await;
        advance_settled(PTIME).await;
    }

    let report = scene.relay.query(SESSION).await.unwrap().unwrap();
    let learned = report.side(Side::B).unwrap().learned.rtp;
    assert_eq!(learned, Some(BOB_TRANSLATED.parse().unwrap()));
    scene.relay.release(SESSION).await.unwrap();
    scene.relay.close().await.unwrap();
}

async fn activity_is_dated_by_the_arrival_and_not_by_the_wait(media: Media) {
    let origin = Instant::now();
    let scene = Plain::new(Costs { media, send: MS, ..Costs::default() });
    let alice = scene.party(ALICE).await;
    let bob = scene.party(BOB).await;
    let (a, _) = scene.call(SESSION, "backlog", [ALICE, BOB]).await;
    advance_settled(PTIME).await;
    let arrive_at = origin.elapsed() + HOP;
    for number in 0..20 {
        alice.send(number, at(a.rtp)).await;
    }
    advance_settled(100 * MS).await;

    assert_eq!(bob.heard().len(), 20);
    let report = scene.relay.query(SESSION).await.unwrap().unwrap();
    assert_eq!(report.last_activity, arrive_at);
    scene.relay.release(SESSION).await.unwrap();
    scene.relay.close().await.unwrap();
}
