//! A party behind an address translator (`AgentMedia::state_address`): its
//! descriptions state its private address while its player stays at its
//! bind, the translator's address, where its packets leave and arrive. It
//! states that address before its first description, or not at all.

use std::net::SocketAddr;

use scenario_harness::Harness;
use sip_message::sdp_stream::first_audio_stream;

/// Alice's and bob's signalling, and alice's private media address
/// (RFC 5737).
const ALICE: &str = "192.0.2.10:5060";
const BOB: &str = "192.0.2.20:5060";
const PRIVATE: &str = "192.0.2.99:40000";

#[tokio::test(start_paused = true)]
async fn a_party_behind_a_translator_states_its_private_address_not_its_bind() {
    let h = Harness::new("media-stated-address");
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", BOB).await;
    let alice_bound = alice.media().bind().await;
    let bob_bound = bob.media().bind().await;
    let private: SocketAddr = PRIVATE.parse().unwrap();
    alice.media().state_address(private);
    let stated = alice.media().offer();
    assert_eq!(first_audio_stream(stated.as_bytes()).unwrap().rtp, Some(private), "{stated}");
    assert!(stated.contains("c=IN IP4 192.0.2.99\r\n"), "{stated}");
    assert_eq!(alice.media().addr(), alice_bound, "her packets stay at her bind");
    let own = bob.media().offer();
    assert_eq!(first_audio_stream(own.as_bytes()).unwrap().rtp, Some(bob_bound), "{own}");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "alice states an address only before its first description")]
async fn a_party_states_an_address_only_before_its_first_description() {
    let h = Harness::new("media-stated-late");
    let alice = h.agent("alice", ALICE).await;
    alice.media().bind().await;
    let first = alice.media().offer();
    assert!(!first.is_empty());
    alice.media().state_address(PRIVATE.parse().unwrap());
}
