//! A change of the session that is refused leaves it as it was (RFC 3264
//! §8), whatever an early answer settled: the keys in force before the offer
//! are in force again, each with the packets it counted.

use std::time::Duration;

use pivot_interpreter::Dir;
use scenario_harness::Turn;
use srtp::{Protector, Suite, Unprotector};

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite};

const SUITE: Suite = Suite::AeadAes128Gcm;

/// The description of the system that states its key all `byte`.
fn keyed(byte: u8) -> String {
    stated(&crypto("1", &key(SUITE, byte)))
}

/// A call set up under the first keys, the party talking for 200 ms; its
/// offer.
async fn talking() -> (End, String) {
    let end = End::under(&[SUITE]).await;
    let offer = end.offers();
    end.answered(1, &keyed(7));
    end.talks();
    tokio::time::sleep(Duration::from_millis(190)).await;
    (end, offer)
}

/// A re-INVITE of the party, answered early under the system's second key
/// and refused 100 ms after.
async fn refused_by_the_system(end: &End) {
    let again = end.writes("a=ptime:20\r\n", Turn::Offer);
    end.crosses(Dir::Out, &invite(2, true, &again));
    end.crosses(Dir::In, &answer(183, "2 INVITE", &keyed(8)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    end.crosses(Dir::In, &answer(488, "2 INVITE", ""));
}

/// A re-INVITE of the system under its second key, answered early by the
/// party and refused 100 ms after.
async fn refused_by_the_party(end: &End) {
    let offer = keyed(8);
    end.crosses(Dir::In, &invite(2, true, &offer));
    let early = end.writes("a=ptime:20\r\n", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(183, "2 INVITE", &early));
    tokio::time::sleep(Duration::from_millis(100)).await;
    end.crosses(Dir::Out, &answer(488, "2 INVITE", ""));
}

/// That the party of `end`, whose first description is `first`, is back under
/// the first keys: it says the rest under its own, hears the system under its
/// own for longer than a key given up serves, and states its own again in a
/// description it repeats.
async fn is_back(end: End, first: &str, whose: &str) {
    let lines = read(first).1;
    end.taken();
    let mut system = Protector::new(key(SUITE, 7), places());
    end.sent((1..=40).map(|seq| protected(&mut system, &packet(0xB, seq)))).await;
    let mut unprotector = Unprotector::new(key_of(&lines[0]), places());
    let mut said = end.taken();
    assert!(said.len() >= 10, "{whose}: {} packets", said.len());
    let own = said.iter_mut().filter_map(|wire| unprotector.unprotect_rtp(wire).ok()).count();
    assert_eq!(own, said.len(), "{whose}: said under the party's first key");
    assert_eq!(read(&end.writes("", Turn::Offer)).1, lines, "{whose}: stated again");
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 40, "{whose}: heard, {:?}", run.srtp);
}

#[tokio::test(start_paused = true)]
async fn a_party_s_offer_answered_early_then_refused_leaves_the_keys_in_use() {
    let (end, first) = talking().await;
    refused_by_the_system(&end).await;
    is_back(end, &first, "the system refuses").await;
}

#[tokio::test(start_paused = true)]
async fn a_system_s_offer_answered_early_then_refused_leaves_the_keys_in_use() {
    let (end, first) = talking().await;
    refused_by_the_party(&end).await;
    is_back(end, &first, "the party refuses").await;
}

/// Only the refused offer is undone: the keys of the one accepted before it
/// stay, its own early answer notwithstanding.
#[tokio::test(start_paused = true)]
async fn a_refusal_undoes_no_offer_accepted_before_it() {
    let (end, _) = talking().await;
    let second = end.writes("a=ptime:20\r\n", Turn::Offer);
    end.crosses(Dir::Out, &invite(2, true, &second));
    end.crosses(Dir::In, &answer(183, "2 INVITE", &keyed(8)));
    end.crosses(Dir::In, &answer(200, "2 INVITE", ""));
    let third = end.writes("a=ptime:30\r\n", Turn::Offer);
    end.crosses(Dir::Out, &invite(3, true, &third));
    end.crosses(Dir::In, &answer(491, "3 INVITE", ""));
    end.taken();
    let mut system = Protector::new(key(SUITE, 8), places());
    end.sent((1..=40).map(|seq| protected(&mut system, &packet(0xB, seq)))).await;
    let mut unprotector = Unprotector::new(key_of(&read(&second).1[0]), places());
    let mut said = end.taken();
    assert!(said.len() >= 10, "{} packets", said.len());
    assert!(said.iter_mut().all(|wire| unprotector.unprotect_rtp(wire).is_ok()));
    let (_, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 40);
}
