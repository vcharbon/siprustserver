//! What a relay counts by interface and over its life: nothing of it goes back
//! when a session goes, whatever ends it.

use std::num::NonZeroUsize;
use std::time::Duration;

use media_relay::{AllocateFailure, InterfaceStatus, RelayClosed};
use media_relay_core::{Notice, SessionId, Side, SideCounters};
use sip_clock::testkit::advance_settled;

use crate::keyring::{on_both, Media};
use crate::plain::{at, Costs, Plain, FIRST_PORT, PAIRS, PTIME};

on_both!(what_the_sides_counted_stays_when_their_sessions_go);

const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const CAROL: &str = "192.0.2.30:49170";
const DAVE: &str = "198.51.100.40:5004";

async fn only(scene: &Plain) -> InterfaceStatus {
    let mut interfaces = scene.relay.interfaces().await.unwrap();
    assert_eq!(interfaces.len(), 1);
    interfaces.remove(0)
}

/// The sides of two sessions, each with an owner of its own, one released and one
/// whose sends panic toward its party, then a third.
async fn what_the_sides_counted_stays_when_their_sessions_go(media: Media) {
    let panics_toward = Some(DAVE.parse().unwrap());
    let costs = Costs { media, panics_toward, ..Costs::default() };
    let scene = Plain::over(costs, PAIRS, NonZeroUsize::new(2).unwrap());
    let [released, doomed, last] = [1, 2, 3].map(SessionId);
    let [alice, carol] = [scene.party(ALICE).await, scene.party(CAROL).await];
    let (a, _) = scene.call(released, "released", [ALICE, BOB]).await;
    for number in 0..5 {
        alice.send(number, at(a.rtp)).await;
        advance_settled(PTIME).await;
    }
    alice.send(5, at(a.rtcp)).await;
    advance_settled(PTIME).await;
    let held = only(&scene).await;
    let SideCounters { received, sent, dropped_strict_source, .. } = held.counters;
    assert_eq!(
        (received.packets, sent.packets, dropped_strict_source),
        (5, 5, 1),
        "her RTP source is no RTCP source"
    );
    assert!(received.bytes > 5 * 100 && sent.bytes > 5 * 100, "{held:?}");
    assert_eq!((held.name.as_str(), held.pairs, held.free_pairs), ("", 8, 6));

    scene.relay.release(released).await.unwrap();
    let after = only(&scene).await;
    assert_eq!((after.counters, after.free_pairs), (held.counters, 8), "the release");

    let (a, _) = scene.call(doomed, "doomed", [CAROL, DAVE]).await;
    carol.send(0, at(a.rtp)).await;
    advance_settled(PTIME).await;
    let after = only(&scene).await.counters;
    assert_eq!((after.received.packets, after.sent.packets), (6, 6), "the panic");
    scene.relay.open(last, "last", Side::A).await.unwrap();

    let status = scene.relay.status().await.unwrap();
    assert_eq!((status.opened, status.released, status.gone), (3, 1, 1));
    assert_eq!(status.counters.sessions, 1);
    scene.relay.close().await.unwrap();
}

/// The control task panics as it reads the relay's counters: the relay ends, and
/// each session is told gone.
#[tokio::test(start_paused = true)]
async fn a_panic_of_the_control_task_ends_the_relay_and_tells_each_session_gone() {
    let panics_counting = Some(FIRST_PORT);
    let mut scene = Plain::new(Costs { panics_counting, ..Costs::default() });
    for id in [1, 2] {
        scene.relay.open(SessionId(id), "one", Side::A).await.unwrap();
    }
    assert_eq!(scene.relay.status().await, Err(RelayClosed));
    for id in [1, 2] {
        let gone = scene.notices.recv().await.expect("each session is told gone");
        assert_eq!(gone.notice, Notice::Gone { session: SessionId(id) });
    }
    assert!(scene.notices.recv().await.is_none(), "the relay is over");
    for port in FIRST_PORT..FIRST_PORT + 4 {
        assert!(scene.is_free(port).await, "port {port} is free on the network");
    }
}

/// What is asked of a relay that ends, or waited as it broke, is refused at once,
/// however long its ports take to close.
#[tokio::test(start_paused = true)]
async fn a_relay_that_breaks_answers_nothing_more_while_it_ends() {
    let close = Duration::from_secs(1);
    let costs = Costs { panics_counting: Some(FIRST_PORT), close, ..Costs::default() };
    let mut scene = Plain::new(costs);
    scene.relay.open(SessionId(1), "one", Side::A).await.unwrap();
    let soon = Duration::from_millis(10);
    let waited = tokio::time::timeout(soon, async {
        tokio::join!(scene.relay.status(), scene.relay.names())
    });
    assert_eq!(waited.await, Ok((Err(RelayClosed), Err(RelayClosed))));
    let opening = scene.relay.open(SessionId(2), "two", Side::A);
    let refused = tokio::time::timeout(soon, opening).await.expect("no wait");
    assert!(matches!(refused, Err(AllocateFailure::Closed(RelayClosed))), "{refused:?}");
    assert!(scene.notices.try_recv().is_err(), "it has not ended");
    let gone = scene.notices.recv().await.expect("then the session is told gone");
    assert_eq!(gone.notice, Notice::Gone { session: SessionId(1) });
}

/// What the relay had counted is read through its handle once it ended, and not before.
#[tokio::test(start_paused = true)]
async fn what_a_relay_had_counted_is_left_as_it_ends() {
    let costs = Costs { panics_counting: Some(FIRST_PORT), ..Costs::default() };
    let mut scene = Plain::over(costs, PAIRS, NonZeroUsize::new(2).unwrap());
    let alice = scene.party(ALICE).await;
    let (a, _) = scene.call(SessionId(1), "one", [ALICE, BOB]).await;
    for number in 0..5 {
        alice.send(number, at(a.rtp)).await;
        advance_settled(PTIME).await;
    }
    let held = only(&scene).await;
    assert_eq!((held.counters.received.packets, held.free_pairs), (5, 6));
    assert_eq!(scene.relay.last_counts(), None, "it runs");

    assert_eq!(scene.relay.status().await, Err(RelayClosed));
    while scene.notices.recv().await.is_some() {}
    let last = scene.relay.last_counts().expect("it ended");
    assert_eq!(last.interfaces, [InterfaceStatus { free_pairs: 8, ..held }]);
    assert_eq!((last.status.opened, last.status.gone), (1, 1));
    assert_eq!(last.status.panics, 2, "the one that ended it, and its port's as it closed");
}
