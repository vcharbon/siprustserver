//! Audio a relay loses or keeps across a hold or a sender's pause, held to a
//! bound: neither the time a way is closed nor a sender's silence hides it.

use callfuzz::heard::SLOW_CHANGE;
use callfuzz::{Dim, FuzzConfig};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::system_tests::{Call, Misdeed};
use super::tests::drawn;
use super::*;

async fn called(drawn: Drawn) -> Call {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let mut call = Call::on(&fabric, 0, (drawn, 40_000, JudgedBy::Packets)).await;
    call.is_answered();
    call
}

async fn ends(mut call: Call) -> Heard {
    call.goes_on_for(1000).await;
    call.hangs_up();
    call.heard().await
}

/// The clauses a run held to 200 ms fails `heard` by, which passes without.
fn held_to_200(heard: Heard) -> Vec<String> {
    assert_eq!(heard.findings, [], "the listener's quality holds");
    let findings = heard.held_within(Some(200)).findings;
    findings.into_iter().map(|finding| finding.clause).collect()
}

/// The longest wait of the callee.
fn longest(heard: &Heard) -> u64 {
    let toward = heard.changes.iter().filter(|change| change.to == CALLEE);
    toward.map(|change| change.wait_ms).max().unwrap()
}

/// A re-offer, then a hold and a resume twice, 100 ms apart, the relay doing
/// `misdeed` from the first of them to 180 ms past the last.
#[tokio::test(start_paused = true)]
async fn a_relay_deaf_across_a_row_with_holds_fails_a_call_held_to_200() {
    for (misdeed, clauses) in [(Misdeed::None, vec![]), (Misdeed::Deaf, vec![SLOW_CHANGE])] {
        let mut call = called(drawn(1, &[])).await;
        call.goes_on_for(1000).await;
        let row = ["sendrecv", "inactive", "sendrecv", "inactive", "sendrecv"];
        for (direction, cseq) in row.into_iter().zip(2..) {
            call.reoffers((0, cseq), (call.parties[0], direction, direction));
            call.does_for(misdeed, if cseq == 6 { 180 } else { 100 }).await;
        }
        assert_eq!(held_to_200(ends(call).await), clauses, "{misdeed:?}");
    }
}

/// The relay keeps the last 60 ms said before a hold of 300 ms, and sends them
/// once the call is resumed.
#[tokio::test(start_paused = true)]
async fn audio_kept_across_a_hold_is_as_late_as_it_comes() {
    let mut call = called(drawn(1, &[])).await;
    let own = call.parties[0];
    call.goes_on_for(1000).await;
    call.misdeed = Misdeed::Queues;
    call.goes_on_for(60).await;
    call.reoffers((0, 2), (own, "inactive", "inactive"));
    call.goes_on_for(300).await;
    call.reoffers((0, 3), (own, "sendrecv", "sendrecv"));
    call.does_for(Misdeed::Queues, 0).await;
    let heard = ends(call).await;
    assert!((340..=370).contains(&longest(&heard)), "{:?}", heard.changes);
}

/// The caller falls silent for 2 s or more, the relay keeping the last 160 ms
/// it said until 20 ms before it talks again.
#[tokio::test(start_paused = true)]
async fn audio_kept_while_its_sender_is_silent_is_as_late_as_it_comes() {
    let none = callfuzz::dims::TABLE.iter().fold(FuzzConfig::default(), |c, r| c.with(r.dim, 0));
    let config = FuzzConfig { change_gap: "1200-2000".parse().unwrap(), ..none };
    let config = config.with(Dim::Silence, 100);
    let of = |seed| Drawn::of(seed, &config, Admits { digits: true, acts: true });
    let silence = |drawn: &Drawn| {
        let [first, second, ..] = &drawn.parties[0].talks[..] else { return None };
        let (until_ms, from_ms) = (first.until_ms?, second.from_ms);
        (from_ms >= until_ms + 2000).then_some((until_ms, from_ms))
    };
    let drawn = (1..).map(of).find(|drawn| silence(drawn).is_some()).unwrap();
    let (until_ms, from_ms) = silence(&drawn).unwrap();
    let mut call = called(drawn).await;
    call.goes_on_for(until_ms - 160).await;
    call.does_for(Misdeed::Queues, from_ms - until_ms + 140).await;
    let heard = ends(call).await;
    assert!(longest(&heard) >= 2000, "{:?}", heard.changes);
}
