//! Calls whose sides are secured: what each party hears, what the wire shows,
//! and that what does not authenticate is no activity.

use std::time::Duration;

use media_harness::player::{Player, PlayerConfig};
use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay_core::{Notice, SessionId, Side};
use sip_clock::testkit::advance_settled;
use sip_net::BindUdpOpts;

use crate::by_hand::{Hands, Ways};
use crate::keyring::{numbered, Media};
use crate::plain::{at, Costs, Plain, INACTIVITY};

const SESSION: SessionId = SessionId(1);
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const MS: Duration = Duration::from_millis(1);

async fn player(scene: &Plain, addr: &str) -> Player {
    let opts = BindUdpOpts::new(addr.parse().unwrap(), 1 << 14);
    let bound = scene.net.bind_udp(opts).await.unwrap();
    let media = scene.keys.party(addr).expect("the scene is secured");
    Player::new(Box::new(media.secure(bound)), PlayerConfig::for_address(addr.parse().unwrap()))
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn two_parties_that_secure_their_media_hear_each_other() {
    let scene = Plain::new(Costs { media: Media::Secured, ..Costs::default() });
    let [alice, bob] = [player(&scene, ALICE).await, player(&scene, BOB).await];
    let (a, b) = scene.call(SESSION, "secured", [ALICE, BOB]).await;
    let alice_plays = alice.say(reference_clip(ClipName::Alice), at(a.rtp));
    let bob_plays = bob.say(reference_clip(ClipName::Bob), at(b.rtp));
    advance_settled(Duration::from_secs(3)).await;
    let sent = [alice_plays.await.unwrap().packets, bob_plays.await.unwrap().packets];
    let [alice_heard, bob_heard] = [alice.stop().await, bob.stop().await];
    let heard = |pcm: &[i16]| classify(pcm, &ClassifyOptions::default()).matched;
    assert_eq!(heard(&alice_heard.pcm), Some(ClipName::Bob));
    assert_eq!(heard(&bob_heard.pcm), Some(ClipName::Alice));
    assert_eq!([bob_heard.packets, alice_heard.packets], sent);
    scene.relay.release(SESSION).await.unwrap();
    scene.relay.close().await.unwrap();
}

/// Both ways, and neither the packet nor its payload.
#[tokio::test(start_paused = true)]
async fn nothing_leaves_a_secured_side_in_the_clear() {
    let hands = Hands::new(Ways { media: Media::Secured, ..Ways::default() });
    let (a, b) = hands.call(SESSION, [ALICE, BOB]).await;
    for number in 0..20 {
        hands.put(a.rtp, ALICE, number);
        hands.put(b.rtp, BOB, number);
    }
    advance_settled(MS).await;
    let handed = hands.handed();
    assert_eq!(handed.len(), 40);
    for handed in handed {
        let clear = handed.bytes.windows(8).any(|octets| octets == [0x80; 8]);
        assert!(!clear, "a payload in the clear from port {}", handed.from);
    }
    assert!(hands.sent().iter().all(|sent| sent.number < 20), "and its party opens each");
    hands.relay.close().await.unwrap();
}

/// A forgery and a copy of her one datagram each second, from Alice's address.
#[tokio::test(start_paused = true)]
async fn forgeries_and_copies_do_not_put_the_inactivity_notice_off() {
    let mut hands = Hands::new(Ways { media: Media::Secured, ..Ways::default() });
    let (a, b) = hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(20 * MS).await;
    hands.put(b.rtp, BOB, 0);
    advance_settled(MS).await;
    let said_to_alice = hands.handed()[0].bytes.clone();
    for second in 0..29 {
        advance_settled(1000 * MS).await;
        hands.put_bytes(a.rtp, ALICE, numbered(second, 182));
        hands.put_bytes(a.rtp, ALICE, said_to_alice.clone());
    }
    advance_settled(998 * MS).await;
    assert!(hands.notices.try_recv().is_err(), "none before it is due");
    hands.put_bytes(a.rtp, ALICE, numbered(29, 182));
    advance_settled(MS).await;
    let notice = hands.notices.try_recv().map(|notice| notice.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SESSION, idle_since: 20 * MS }));
    assert_eq!(INACTIVITY, 30_000 * MS);
    let report = hands.relay.query(SESSION).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap().counters;
    assert_eq!((side_a.received.packets, side_a.dropped_not_authentic), (0, 59));
    hands.relay.close().await.unwrap();
}

/// They are at the port, unread, as the notice falls due.
#[tokio::test(start_paused = true)]
async fn forgeries_that_wait_as_the_notice_falls_due_are_no_activity() {
    let port = crate::plain::FIRST_PORT;
    let ways =
        Ways { media: Media::Secured, dated: true, unawaited: Some(port), ..Ways::default() };
    let mut hands = Hands::new(ways);
    hands.call(SESSION, [ALICE, BOB]).await;
    advance_settled(INACTIVITY - MS).await;
    for number in 0..10 {
        hands.put_bytes(port, ALICE, numbered(number, 182));
    }
    advance_settled(MS).await;
    let notice = hands.notices.try_recv().map(|notice| notice.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SESSION, idle_since: Duration::ZERO }));
    hands.relay.close().await.unwrap();
}
