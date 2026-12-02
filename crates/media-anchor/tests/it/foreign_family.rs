//! An offer stating its stream at an IPv6 address, toward a relay whose side
//! facing the caller has an IPv4 address only: the relay could not send her
//! media, so the call is refused 488 (RFC 3261 §21.4.26) before any leg is
//! dialled, and the session the relay granted is released.

use std::time::Duration;

use crate::scene::{Anchored, HOP};

/// Alice's offer: one PCMU stream at an RFC 3849 address.
const OFFER_V6: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP6 2001:db8::10\r\ns=-\r\n\
                        c=IN IP6 2001:db8::10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";

#[tokio::test(start_paused = true)]
async fn an_ipv6_offer_toward_an_ipv4_side_is_refused_488_and_its_session_released() {
    let anchored = Anchored::new("anchored-ipv6-offer-refused", 8).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER_V6).through(scene.b2bua.addr).send().await;
    call.expect(488).await;
    scene.h.advance(HOP).await;
    scene.h.advance(Duration::from_secs(1)).await;
    assert_eq!(anchored.sessions().await, 0, "the session granted is released");
    anchored.finish().await;
}
