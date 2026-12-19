//! A datagram the fabric cannot deliver at a recording's close: a media
//! datagram sent toward a media bind released within the grace is a call's
//! last packet, recorded on the media plane with that fate; any other, a
//! SIP datagram above all, fails the layer audit as undeliverable.

use std::sync::Arc;
use std::time::Duration;

use layer_harness::{Recorder, RunContext, TransportKind};
use rtp_trace::Fate;
use sip_clock::Clock;
use sip_net_testkit::{
    with_all_contracts, ScopedAuditOptions, SimulatedSignalingNetwork, WrappedNetwork,
};

use crate::media_plane::{bind, bind_media, rtp, ALICE, BOB};

/// The fabric's hop.
const TRANSIT_MS: u64 = 100;

/// A recording of a fabric of [`TRANSIT_MS`] per hop, on a test clock from 0.
fn recording() -> WrappedNetwork {
    let recorder = Recorder::with_clock(TransportKind::Fake, Clock::test_at(0));
    with_all_contracts(
        Arc::new(SimulatedSignalingNetwork::new(TRANSIT_MS)),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    )
}

/// Alice's media bind sends one RTP packet to bob's media bind `after` its
/// release; the recording's verdict at close and the packet's fate.
async fn sent_after_release(after: Duration) -> (Result<(), String>, Fate) {
    let wrapped = recording();
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind_media(&wrapped, BOB).await;
    let to = bob.local_addr();
    drop(bob);
    tokio::time::sleep(after).await;
    alice.send_to(&rtp(0), to).await.unwrap();
    let verdict = wrapped.recording.close().await.map_err(|v| v.check.to_string());
    let fate = wrapped.recording.media().records().first().map(|r| r.fate).unwrap();
    (verdict, fate)
}

#[tokio::test(start_paused = true)]
async fn a_media_packet_sent_within_the_grace_after_its_takers_release_passes_the_audit() {
    let (verdict, fate) = sent_after_release(Duration::from_millis(TRANSIT_MS)).await;
    assert_eq!(verdict, Ok(()));
    assert_eq!(fate, Fate::Released);
}

#[tokio::test(start_paused = true)]
async fn a_media_packet_sent_past_the_grace_after_its_takers_release_is_undeliverable() {
    let (verdict, fate) = sent_after_release(Duration::from_millis(TRANSIT_MS + 21)).await;
    assert_eq!(verdict, Err("A2_undeliverable".to_string()));
    assert_eq!(fate, Fate::InFlight);
}

/// Bob's bind is released at 0 and alice sends to it at 1 s, past the
/// grace; a later bind at bob's address, made at 2 s and released at once,
/// does not make that packet the later bind's last.
#[tokio::test(start_paused = true)]
async fn a_media_packet_past_the_grace_stays_undeliverable_when_its_address_is_bound_again() {
    let wrapped = recording();
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind_media(&wrapped, BOB).await;
    let to = bob.local_addr();
    drop(bob);
    tokio::time::sleep(Duration::from_secs(1)).await;
    alice.send_to(&rtp(0), to).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(bind_media(&wrapped, BOB).await);
    let verdict = wrapped.recording.close().await.map_err(|v| v.check.to_string());
    assert_eq!(verdict, Err("A2_undeliverable".to_string()));
    let fates: Vec<Fate> = wrapped.recording.media().records().iter().map(|r| r.fate).collect();
    assert_eq!(fates, [Fate::InFlight]);
}

/// Alice sends toward bob's address before any bind holds it; a bind made
/// there 1 s later and released 1 s after does not make it its last packet.
#[tokio::test(start_paused = true)]
async fn a_media_packet_sent_before_its_takers_bind_is_undeliverable_after_its_release() {
    let wrapped = recording();
    let alice = bind_media(&wrapped, ALICE).await;
    alice.send_to(&rtp(0), BOB.parse().unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let bob = bind_media(&wrapped, BOB).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(bob);
    let verdict = wrapped.recording.close().await.map_err(|v| v.check.to_string());
    assert_eq!(verdict, Err("A2_undeliverable".to_string()));
}

#[tokio::test(start_paused = true)]
async fn a_media_packet_toward_an_address_no_bind_ever_held_is_undeliverable() {
    let wrapped = recording();
    let alice = bind_media(&wrapped, ALICE).await;
    alice.send_to(&rtp(0), BOB.parse().unwrap()).await.unwrap();
    let verdict = wrapped.recording.close().await.map_err(|v| v.check.to_string());
    assert_eq!(verdict, Err("A2_undeliverable".to_string()));
}

#[tokio::test(start_paused = true)]
async fn a_sip_datagram_toward_a_released_bind_fails_the_audit_as_it_always_did() {
    let wrapped = recording();
    let alice = bind(&wrapped, ALICE).await;
    let bob = bind(&wrapped, BOB).await;
    let to = bob.local_addr();
    drop(bob);
    alice.send_to(b"OPTIONS sip:bob@example.com SIP/2.0\r\n\r\n", to).await.unwrap();
    let violation = wrapped.recording.close().await.unwrap_err();
    assert_eq!(violation.check, "A2_undeliverable");
    assert_eq!(
        violation.detail,
        format!("{ALICE} → {BOB} never delivered (no endpoint bound)"),
        "the detail it always had"
    );
}

#[tokio::test(start_paused = true)]
async fn a_sip_datagram_from_a_sip_bind_toward_a_released_media_bind_is_undeliverable() {
    let wrapped = recording();
    let alice = bind(&wrapped, ALICE).await;
    let bob = bind_media(&wrapped, BOB).await;
    let to = bob.local_addr();
    drop(bob);
    alice.send_to(b"OPTIONS sip:bob@example.com SIP/2.0\r\n\r\n", to).await.unwrap();
    let violation = wrapped.recording.close().await.unwrap_err();
    assert_eq!(violation.check, "A2_undeliverable");
}
