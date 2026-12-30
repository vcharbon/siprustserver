//! How soon after a change its listener hears the other party again, held to a
//! bound: a stand-in relay late or deaf for longer fails its call, whenever
//! that begins, and a sound one passes, as does a run that states no bound.

use callfuzz::heard::SLOW_CHANGE;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::system_tests::{Call, Misdeed};
use super::tests::drawn;
use super::*;

/// What a run held to 200 ms fails the call `heard` by; one held to none
/// passes it.
fn held_to_200(heard: Heard) -> Vec<String> {
    assert_eq!(heard.findings, [], "the listener's quality holds");
    let heard = heard.held_within(Some(200));
    heard.findings.into_iter().map(|finding| finding.clause).collect()
}

/// A call answered a second ago, nothing drawn on it.
async fn talking() -> Call {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let mut call = Call::on(&fabric, 0, (drawn(1, &[]), 40_000, JudgedBy::Packets)).await;
    call.is_answered();
    call.goes_on_for(1000).await;
    call
}

/// The caller re-offers its session unchanged by its `nth` re-INVITE.
fn reoffers(call: &mut Call, nth: u32) {
    call.reoffers((0, 1 + nth), (call.parties[0], "sendrecv", "sendrecv"));
}

async fn ends(mut call: Call) -> Heard {
    call.goes_on_for(1000).await;
    call.hangs_up();
    call.heard().await
}

/// A re-offer whose first packet is heard, the relay doing `misdeed` for 280 ms
/// from the next one on.
async fn past_the_first_packet(misdeed: Misdeed) -> Heard {
    let mut call = talking().await;
    reoffers(&mut call, 1);
    call.goes_on_for(20).await;
    call.does_for(misdeed, 280).await;
    ends(call).await
}

#[tokio::test(start_paused = true)]
async fn a_hole_past_the_first_packet_of_a_change_fails_a_call_held_to_200() {
    assert_eq!(held_to_200(past_the_first_packet(Misdeed::None).await), [""; 0]);
    assert_eq!(held_to_200(past_the_first_packet(Misdeed::Deaf).await), [SLOW_CHANGE]);
}

/// Every packet is heard, those of the first 400 ms at once.
#[tokio::test(start_paused = true)]
async fn audio_kept_for_400_ms_fails_a_call_held_to_200() {
    for (misdeed, clauses) in [(Misdeed::None, vec![]), (Misdeed::Queues, vec![SLOW_CHANGE])] {
        let mut call = talking().await;
        reoffers(&mut call, 1);
        call.does_for(misdeed, 400).await;
        assert_eq!(held_to_200(ends(call).await), clauses, "{misdeed:?}");
    }
}

/// None of the four stretches is as long as the bound.
#[tokio::test(start_paused = true)]
async fn a_relay_deaf_across_a_row_of_changes_fails_a_call_held_to_200() {
    for (misdeed, clauses) in [(Misdeed::None, vec![]), (Misdeed::Deaf, vec![SLOW_CHANGE])] {
        let mut call = talking().await;
        for nth in 1..=4 {
            reoffers(&mut call, nth);
            call.does_for(misdeed, 100).await;
        }
        assert_eq!(held_to_200(ends(call).await), clauses, "{misdeed:?}");
    }
}

/// The caller holds the call for 300 ms, its peer told so or not.
#[tokio::test(start_paused = true)]
async fn a_relay_that_takes_a_hold_300_ms_late_fails_a_call_held_to_200() {
    for (told, answers, clauses) in
        [("sendonly", "recvonly", vec![]), ("sendrecv", "sendrecv", vec![SLOW_CHANGE])]
    {
        let mut call = talking().await;
        let own = call.parties[0];
        call.asks((0, 2), (own, "sendonly", told));
        call.accepts((0, 2), answers);
        call.goes_on_for(300).await;
        reoffers(&mut call, 2);
        assert_eq!(held_to_200(ends(call).await), clauses, "{told}");
    }
}

/// A re-offer whose peer answers it 300 ms later.
#[tokio::test(start_paused = true)]
async fn a_relay_deaf_while_an_offer_waits_for_its_answer_fails_a_call_held_to_200() {
    for (misdeed, clauses) in [(Misdeed::None, vec![]), (Misdeed::Deaf, vec![SLOW_CHANGE])] {
        let mut call = talking().await;
        let own = call.parties[0];
        call.asks((0, 2), (own, "sendrecv", "sendrecv"));
        call.does_for(misdeed, 300).await;
        call.accepts((0, 2), "sendrecv");
        assert_eq!(held_to_200(ends(call).await), clauses, "{misdeed:?}");
    }
}
