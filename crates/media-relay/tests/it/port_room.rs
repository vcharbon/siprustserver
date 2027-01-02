//! A port's room is bounded in bytes, not in datagrams alone.

use std::time::Duration;

use media_relay_core::{Release, SessionId, Side};
use sip_clock::testkit::advance_settled;

use crate::keyring::{on_both, Media};
use crate::plain::{at, Costs, Plain};

on_both!(a_burst_of_large_datagrams_finds_a_room_bounded_in_bytes);

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const MS: Duration = Duration::from_millis(1);
/// A thousand datagrams of this size are 1.4 MB.
const LEN: usize = 1400;
const SENT: u32 = 1000;
/// More than a port may hold.
const HELD_MAX: u64 = 512 * 1024;

async fn a_burst_of_large_datagrams_finds_a_room_bounded_in_bytes(media: Media) {
    let scene = Plain::new(Costs { media, send: MS, ..Costs::default() });
    let alice = scene.party(ALICE).await;
    let _bob = scene.party(BOB).await;
    let (a, _) = scene.call(SESSION, "large", [ALICE, BOB]).await;
    for number in 0..SENT {
        alice.send_sized(number, LEN, at(a.rtp)).await;
    }
    advance_settled(2 * MS).await;
    let Release::Released(report) = scene.relay.release(SESSION).await.unwrap() else {
        panic!("the session is held");
    };
    advance_settled(2 * MS).await;

    let status = scene.relay.status().await.unwrap();
    assert!(status.overflowed > 0, "{status:?}");
    assert!(status.stale_arrivals * LEN as u64 <= HELD_MAX, "{status:?}");
    let taken = report.side(Side::A).unwrap().counters.received.packets;
    let counted = taken + status.overflowed + status.stale_arrivals;
    assert_eq!(counted, u64::from(SENT));
    let of = |side| report.side(side).unwrap().overflowed;
    assert_eq!((of(Side::A), of(Side::B)), (Some(status.overflowed), Some(0)));
    scene.relay.close().await.unwrap();
}

/// Bob's RTCP alone floods: each side is told what its own two ports lost.
#[tokio::test(start_paused = true)]
async fn what_found_no_room_at_either_port_of_a_side_is_told_of_that_side() {
    let scene = Plain::new(Costs { media: Media::Clear, send: MS, ..Costs::default() });
    let bob_rtcp = scene.party("198.51.100.20:5005").await;
    let (_, b) = scene.call(SESSION, "rtcp", [ALICE, BOB]).await;
    for number in 0..SENT {
        bob_rtcp.send_sized(number, LEN, at(b.rtcp)).await;
    }
    advance_settled(2 * MS).await;
    let Release::Released(report) = scene.relay.release(SESSION).await.unwrap() else {
        panic!("the session is held");
    };
    let overflowed = scene.relay.status().await.unwrap().overflowed;
    let of = |side| report.side(side).unwrap().overflowed;
    assert!(overflowed > 0);
    assert_eq!((of(Side::A), of(Side::B)), (Some(0), Some(overflowed)));
    scene.relay.close().await.unwrap();
}
