//! The keys of an INVITE several callees answer early, each on a dialog of
//! its own: each serves until the final answer, and what is on its way after
//! that. A key changed in one dialog serves what is on its way and no more.

use std::time::Duration;

use pivot_interpreter::Dir;
use scenario_harness::Turn;
use srtp::{Protector, Suite};

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite, message};

const SUITE: Suite = Suite::AeadAes128Gcm;

/// The early answer of the callee whose audio is at `port` and whose key is
/// all `byte`.
fn keyed(byte: u8, port: &str) -> String {
    stated(&crypto("1", &key(SUITE, byte))).replace("30000", port)
}

/// `wire` on the dialog of the second callee.
fn of_the_second(wire: Vec<u8>) -> Vec<u8> {
    String::from_utf8(wire).expect("text").replace("tag=b1", "tag=b2").into_bytes()
}

/// An INVITE two callees answered early.
async fn forked() -> End {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.crosses(Dir::In, &answer(183, "1 INVITE", &keyed(7, "30000")));
    end.crosses(Dir::In, &of_the_second(answer(183, "1 INVITE", &keyed(8, "30020"))));
    end
}

/// The packets numbered `numbers` of the first callee.
fn of_the_first(by: &mut Protector, numbers: std::ops::RangeInclusive<u16>) -> Vec<Vec<u8>> {
    numbers.map(|seq| protected(by, &packet(0xB, seq))).collect()
}

/// The first callee is heard past the second's answer, and is then the one
/// that accepts, under the key and at the address it stated: neither is a
/// fault.
#[tokio::test(start_paused = true)]
async fn the_first_of_two_early_callees_is_heard_until_it_accepts() {
    let end = forked().await;
    let mut by = Protector::new(key(SUITE, 7), places());
    end.sent(of_the_first(&mut by, 1..=100)).await;
    end.answered(1, &keyed(7, "30000"));
    end.sent(of_the_first(&mut by, 101..=140)).await;
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 140, "{:?}", srtp_of(&run));
    assert!(failures(&run, &trace).is_empty(), "{:?}", failures(&run, &trace));
}

/// Once the second accepts, the first is heard for what was on its way.
#[tokio::test(start_paused = true)]
async fn an_early_callee_not_taken_is_heard_for_half_a_second_more() {
    let end = forked().await;
    let mut by = Protector::new(key(SUITE, 7), places());
    end.sent(of_the_first(&mut by, 1..=100)).await;
    end.crosses(Dir::In, &of_the_second(answer(200, "1 INVITE", &keyed(8, "30020"))));
    end.sent(of_the_first(&mut by, 101..=120)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    end.sent(of_the_first(&mut by, 121..=130)).await;
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 120, "{:?}", srtp_of(&run));
}

/// An UPDATE one callee makes meanwhile (RFC 3311 §5.1) settles its own
/// exchange, not the INVITE's.
#[tokio::test(start_paused = true)]
async fn an_update_before_the_final_answer_ends_no_early_callee() {
    let end = forked().await;
    let offer = keyed(9, "30020");
    let update = message("UPDATE sip:alice@192.0.2.10 SIP/2.0", "1 UPDATE", true, &offer);
    end.crosses(Dir::In, &of_the_second(update));
    let own = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &of_the_second(answer(200, "1 UPDATE", &own)));
    let mut by = Protector::new(key(SUITE, 7), places());
    end.sent(of_the_first(&mut by, 1..=100)).await;
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 100, "{:?}", srtp_of(&run));
}

/// A re-INVITE answered early gives up the key before, and its refusal gives
/// it back (RFC 3264 §8).
#[tokio::test(start_paused = true)]
async fn a_change_answered_early_gives_up_the_key_its_refusal_gives_back() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.answered(1, &keyed(7, "30000"));
    let again = end.writes("a=ptime:20\r\n", Turn::Offer);
    end.crosses(Dir::Out, &invite(2, true, &again));
    end.crosses(Dir::In, &answer(183, "2 INVITE", &keyed(8, "30000")));
    let mut by = Protector::new(key(SUITE, 7), places());
    end.sent(of_the_first(&mut by, 1..=50)).await;
    end.crosses(Dir::In, &answer(488, "2 INVITE", ""));
    end.sent(of_the_first(&mut by, 51..=100)).await;
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 75, "25 in 500 ms, {:?}", srtp_of(&run));
}

/// Five callees answer early, and the first accepts past the wrap of its
/// numbering: its counters are those it had.
#[tokio::test(start_paused = true)]
async fn the_first_of_five_early_callees_keeps_its_counters() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.crosses(Dir::In, &answer(183, "1 INVITE", &keyed(7, "30000")));
    let mut by = Protector::new(key(SUITE, 7), places());
    let numbers = (65_500..=65_535).chain(0..=13).chain([20_000]);
    end.sent(numbers.map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
    for callee in 2..=5_u8 {
        let early = answer(183, "1 INVITE", &keyed(6 + callee, &format!("300{callee}0")));
        let early = String::from_utf8(early).expect("text");
        let early = early.replace("tag=b1", &format!("tag=b{callee}"));
        end.crosses(Dir::In, early.as_bytes());
    }
    end.answered(1, &keyed(7, "30000"));
    end.sent((40_000..=40_039).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 36 + 15 + 40, "{:?}", srtp_of(&run));
}
