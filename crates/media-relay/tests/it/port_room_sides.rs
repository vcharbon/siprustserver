//! What found no room at a side's two ports is told in that side's report.

use std::time::Duration;

use media_relay_core::{Release, SessionId, Side};
use sip_clock::testkit::advance_settled;

use crate::plain::{at, Costs, Plain};

const SESSION: SessionId = SessionId(1);
const MS: Duration = Duration::from_millis(1);

/// Bob's RTCP alone floods.
#[tokio::test(start_paused = true)]
async fn what_found_no_room_at_either_port_of_a_side_is_told_of_that_side() {
    let scene = Plain::new(Costs { send: MS, ..Costs::default() });
    let bob_rtcp = scene.party("198.51.100.20:5005").await;
    let parties = ["192.0.2.10:49170", "198.51.100.20:5004"];
    let (_, b) = scene.call(SESSION, "rtcp", parties).await;
    for number in 0..1_000 {
        bob_rtcp.send_sized(number, 1_400, at(b.rtcp)).await;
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
