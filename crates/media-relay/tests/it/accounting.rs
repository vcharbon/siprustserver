//! Every datagram that reaches a port is counted once: taken or dropped on
//! its side, found no room, or left when the port was released.

use std::time::Duration;

use media_relay_core::{Release, SessionId, Side};
use sip_clock::testkit::advance_settled;
use sip_net::BindUdpOpts;

use crate::keyring::{on_both, Media};
use crate::plain::{at, Costs, Plain, FIRST_PORT};

on_both!(the_surplus_of_a_flood_and_what_a_release_leaves_unread_are_counted);

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const MS: Duration = Duration::from_millis(1);

/// Three datagrams a millisecond on a relay that sends one: at the release,
/// after 2 s, some were forwarded, some found the port's room full and some
/// wait in it.
async fn the_surplus_of_a_flood_and_what_a_release_leaves_unread_are_counted(media: Media) {
    let scene = Plain::new(Costs { media, send: MS, ..Costs::default() });
    let alice = scene.party(ALICE).await;
    let bob = scene.party(BOB).await;
    let (a, _) = scene.call(SESSION, "flooded", [ALICE, BOB]).await;

    let sent = 6000;
    for number in 0..sent {
        alice.send(number, at(a.rtp)).await;
        if number % 3 == 2 {
            advance_settled(MS).await;
        }
    }
    advance_settled(2 * MS).await;
    let waiting = scene.relay.status().await.unwrap();
    assert!(waiting.overflowed > 0, "counted while the port is bound");
    let Release::Released(report) = scene.relay.release(SESSION).await.unwrap() else {
        panic!("the session is held");
    };
    advance_settled(2 * MS).await;

    let side_a = report.side(Side::A).unwrap().counters;
    let status = scene.relay.status().await.unwrap();
    assert!(status.stale_arrivals >= 1000, "a full room is left: {status:?}");
    assert_eq!(status.overflowed, waiting.overflowed, "kept past the release");
    let counted = side_a.received.packets + status.overflowed + status.stale_arrivals;
    assert_eq!(counted, u64::from(sent));
    let sent_on = report.side(Side::B).unwrap().counters.sent.packets;
    assert_eq!(bob.heard().len() as u64, sent_on, "what was sent, and nothing after");
    scene.relay.close().await.unwrap();
}

/// The RTCP port is another's, which the network takes its time to say: what
/// reached the RTP port meanwhile is counted as the port is unbound.
#[tokio::test(start_paused = true)]
async fn what_reached_the_rtp_port_of_a_pair_refused_is_counted() {
    let rtcp = FIRST_PORT + 1;
    let scene = Plain::new(Costs { bind: Some((rtcp, 100 * MS)), ..Costs::default() });
    let _squatter = scene.net.bind_udp(BindUdpOpts::new(at(rtcp), 8)).await.unwrap();
    let alice = scene.party(ALICE).await;
    let relay = scene.relay.clone();
    let opening = tokio::spawn(async move { relay.allocate(SESSION, Side::A).await });
    advance_settled(MS).await;
    for number in 0..3 {
        alice.send(number, at(FIRST_PORT)).await;
    }
    advance_settled(100 * MS).await;

    assert_eq!(opening.await.unwrap().unwrap().rtp, FIRST_PORT + 2, "the next pair binds");
    assert_eq!(scene.relay.status().await.unwrap().stale_arrivals, 3);
    scene.relay.release(SESSION).await.unwrap();
    scene.relay.close().await.unwrap();
}
