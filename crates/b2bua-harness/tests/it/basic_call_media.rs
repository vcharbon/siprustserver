//! Real RTP media through the real B2BUA, the canonical call's media variant.
//!
//! Each party's description is carried over SIP through the B2BUA, and each
//! party sends to the address the description it received states. The B2BUA
//! is signalling-only (no relay), so media crosses peer to peer between the
//! parties' media binds on the run's recorded fabric: a B2BUA that mangled
//! the relayed `c=`/`m=` would send it elsewhere, and the run's end, which
//! judges what each party heard and the media rules, would fail.

use b2bua_harness::B2buaScene;

#[tokio::test(start_paused = true)]
async fn alice_and_bob_hear_each_other_through_b2bua() {
    let s = B2buaScene::new("b2bua-basic-media").await;
    let mut dialog = s.call().with_media().establish().await;
    s.hangup(&mut dialog).await;
    assert_eq!(s.alice.media().heard().sources, vec![s.bob.media().addr()], "peer to peer");
    assert_eq!(s.bob.media().heard().sources, vec![s.alice.media().addr()], "peer to peer");
    let report = s.finish().await;
    assert!(report.media_forwarding().is_empty(), "no element between the parties");
    assert!(report.media_findings().iter().all(|f| !f.gates()), "{:?}", report.media_findings());
}
