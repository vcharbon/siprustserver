//! Which plane a datagram is on: the binds at its two ends decide, never its
//! content. Between two media binds it is media; with a SIP bind, or an
//! address no bind of the recording holds, at either end it is SIP, as on a
//! recording that binds no media endpoint. An address stays a media bind's
//! after the bind is released, until a SIP bind takes it.

use std::time::Duration;

use crate::media_plane::{bind, bind_media, recording, rtp, sip_kinds, ALICE, BOB};

const NOBODY: &str = "198.51.100.99:5004";

#[tokio::test(start_paused = true)]
async fn rtp_between_a_media_bind_and_a_sip_bind_is_sip_both_ways() {
    let (_, wrapped) = recording(|_| false);
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind(&wrapped, BOB).await;
    alice.send_to(&rtp(0), bob.local_addr()).await.unwrap();
    bob.send_to(&rtp(1), alice.local_addr()).await.unwrap();
    wrapped.network.await_in_flight(Duration::from_secs(1)).await;
    assert_eq!(bob.recv().await.unwrap().raw.as_ref(), rtp(0).as_slice());
    assert_eq!(alice.recv().await.unwrap().raw.as_ref(), rtp(1).as_slice());

    let sends = ["SendCalled", "SendResult", "SendCalled", "SendResult"];
    let arrivals = ["RecvItem", "RecvItem", "RecvConsumed", "RecvConsumed"];
    let binds = ["BindAcquire", "BindAcquire"];
    assert_eq!(sip_kinds(&wrapped), [&binds[..], &sends, &arrivals].concat());
    assert!(wrapped.recording.media().is_empty());
}

#[tokio::test(start_paused = true)]
async fn rtp_from_a_media_bind_toward_an_address_no_bind_holds_is_sip() {
    let (_, wrapped) = recording(|_| false);
    let alice = bind_media(&wrapped, ALICE).await;
    alice.send_to(&rtp(0), NOBODY.parse().unwrap()).await.unwrap();
    wrapped.network.await_in_flight(Duration::from_secs(1)).await;

    assert_eq!(sip_kinds(&wrapped), ["BindAcquire", "SendCalled", "SendResult"]);
    assert!(wrapped.recording.media().is_empty());
    drop(alice);
    let undelivered = wrapped.recording.close().await;
    assert_eq!(undelivered.map_err(|v| v.check), Err("A2_undeliverable".to_string()));
}

#[tokio::test(start_paused = true)]
async fn a_packet_in_flight_from_a_released_media_bind_settles_on_the_media_plane() {
    let (_, wrapped) = recording(|_| false);
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind_media(&wrapped, BOB).await;
    alice.send_to(&rtp(0), bob.local_addr()).await.unwrap();
    drop(alice);
    wrapped.network.await_in_flight(Duration::from_secs(1)).await;
    assert_eq!(bob.recv().await.unwrap().raw.as_ref(), rtp(0).as_slice());

    let trace = wrapped.recording.media();
    let [record] = trace.records() else { panic!("one record: {trace:?}") };
    assert!(record.delivered(), "{record:?}");
    assert!(!sip_kinds(&wrapped).contains(&"RecvItem"), "{:?}", sip_kinds(&wrapped));
}

#[tokio::test(start_paused = true)]
async fn a_sip_bind_at_a_released_media_address_takes_it_off_the_media_plane() {
    let (_, wrapped) = recording(|_| false);
    let bob = bind_media(&wrapped, BOB).await;
    drop(bind_media(&wrapped, ALICE).await);
    let alice = bind(&wrapped, ALICE).await;
    bob.send_to(&rtp(0), alice.local_addr()).await.unwrap();
    wrapped.network.await_in_flight(Duration::from_secs(1)).await;
    assert_eq!(alice.recv().await.unwrap().raw.as_ref(), rtp(0).as_slice());

    assert!(wrapped.recording.media().is_empty());
    let kinds = sip_kinds(&wrapped);
    let exchange = ["SendCalled", "SendResult", "RecvItem", "RecvConsumed"];
    assert_eq!(kinds[kinds.len() - exchange.len()..], exchange, "{kinds:?}");
}
