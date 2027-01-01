//! What the keys of a call are drawn from.

use scenario_harness::{Harness, Turn};

use super::steps::tests::sdp;
use super::tests::drawn;
use super::*;

/// The offer of the caller of the call `drawn`, its media SRTP and its ports
/// from `rtp_base`, its address left out: its keys with it.
async fn stated(drawn: Drawn, rtp_base: u16) -> String {
    let h = Harness::new("the-keys-of-a-call");
    let ips = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
    let clock = h.recorder().clock().clone();
    let end = Some(SrtpEnd { suites: Vec::new() });
    let srtp = SrtpEnds { caller: end.clone(), called: end };
    let by = JudgedBy::Packets;
    let audio = Audio::bind_secured(&h, drawn, ips, rtp_base, clock, by, &srtp).await.unwrap();
    let own = sdp("192.0.2.1:9".parse().unwrap(), "sendrecv");
    let keyed = audio.describes(CALLER).expect("its media is SRTP").keyed(&own, Turn::Offer);
    audio.stop().await;
    assert!(keyed.contains("a=crypto:"), "{keyed}");
    keyed
}

/// A call run again states its keys again, whatever ports it is given.
#[tokio::test(start_paused = true)]
async fn a_call_states_the_same_keys_from_any_port() {
    assert_eq!(stated(drawn(7, &[]), 40_000).await, stated(drawn(7, &[]), 40_100).await);
}

/// Each call of a run that replays one seed states keys of its own.
#[tokio::test(start_paused = true)]
async fn two_calls_of_one_seed_state_other_keys() {
    let [one, other] = [1, 2].map(|number| stated(drawn(7, &[]).numbered(number), 40_000));
    assert_ne!(one.await, other.await);
}
