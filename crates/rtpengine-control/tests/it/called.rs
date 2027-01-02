//! A party that is offered a description: its DTLS handshake and its answer
//! leave it at the same time, and the relay fails for good a handshake of a
//! certificate it was not told of.

use rtpengine_ng::Side;
use sip_message::sdp_webrtc::read_offer;
use sip_message::SdpDirection;

use crate::bench::{state_plain, Bench, PLACES, SESSION};
use crate::party::{formats, Endpoint, PARTY};

/// The party starts its handshake as soon as it can reach the relay: at the
/// offer where that states a candidate, else once its answer is taken.
async fn called(place: Side, is_plain_known: bool) -> Bench {
    let (bench, mut session) = Bench::opened(place).await;
    if is_plain_known {
        state_plain(&mut session).await.expect("taken");
    }
    let handshake = || bench.relay(|relay| relay.handshake(SESSION, place, &PARTY.fingerprint()));
    let offering = session.offering().expect("an offer");
    let offer = offering.write(&formats(), SdpDirection::SendRecv);
    let offer = read_offer(&offer).expect("an offer that reads");
    if !offer.candidates.is_empty() {
        handshake();
    }
    let party = Endpoint { setup: "active", ..PARTY };
    session.party_answered(&party.answer()).await.expect("taken");
    if offer.candidates.is_empty() {
        handshake();
    }
    bench
}

#[tokio::test(start_paused = true)]
async fn the_handshake_of_a_party_called_finds_its_certificate_known() {
    for place in PLACES {
        for is_plain_known in [false, true] {
            let bench = called(place, is_plain_known).await;
            let is_secured = bench.relay(|relay| relay.is_secured(SESSION, place));
            assert!(is_secured, "{place:?}, the plain party known: {is_plain_known}");
        }
    }
}
