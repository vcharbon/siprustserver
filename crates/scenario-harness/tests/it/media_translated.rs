//! A party behind an address translator (`AgentMedia::state_address`): its
//! descriptions state its private address while its player stays at its
//! bind, the translator's address, where its packets leave and arrive.

use std::net::SocketAddr;

use scenario_harness::Harness;
use sip_message::sdp_stream::first_audio_stream;

/// Alice's signalling and her private media address (RFC 5737).
const ALICE: &str = "192.0.2.10:5060";
const PRIVATE: &str = "192.0.2.99:40000";

#[tokio::test(start_paused = true)]
async fn a_party_behind_a_translator_states_its_private_address_not_its_bind() {
    let h = Harness::new("media-stated-address");
    let alice = h.agent("alice", ALICE).await;
    let bound = alice.media().bind().await;
    let private: SocketAddr = PRIVATE.parse().unwrap();
    let before = alice.media().offer();
    assert_eq!(first_audio_stream(before.as_bytes()).unwrap().rtp, Some(bound));
    alice.media().state_address(private);
    let after = alice.media().offer();
    assert_eq!(first_audio_stream(after.as_bytes()).unwrap().rtp, Some(private), "{after}");
    assert!(after.contains("c=IN IP4 192.0.2.99\r\n"), "{after}");
    assert_eq!(alice.media().addr(), bound, "her packets stay at her bind");
    h.finish().await;
}
