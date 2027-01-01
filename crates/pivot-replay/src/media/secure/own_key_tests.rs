//! A key belongs to one direction (RFC 4568 §7.1.1): the party's own, given
//! back by the system, is refused whatever is written around it.

use pivot_interpreter::Dir;
use scenario_harness::Turn;
use srtp::Suite;

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite};

const SUITE: Suite = Suite::AeadAes128Gcm;
const OWN: [&str; 1] = ["media-key-refused own-key"];

/// What fails once the system re-INVITEs with `offer` and the party answers;
/// its answer.
async fn reoffered(end: End, offer: &str) -> (String, Vec<String>) {
    end.crosses(Dir::In, &invite(3, true, offer));
    let own = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(200, "3 INVITE", &own));
    let (run, trace) = end.ended().await;
    (own, named(&failures(&run, &trace)))
}

#[tokio::test(start_paused = true)]
async fn the_party_s_key_answered_with_another_lifetime_or_mki_is_refused() {
    for around in ["|2^31", "|1:4", "|2^31|1:4"] {
        let end = End::under(&[SUITE]).await;
        let own = read(&end.offers()).1;
        end.answered(1, &stated(&format!("a=crypto:1 {} {}{around}\r\n", own[0].1, own[0].2)));
        let (run, trace) = end.ended().await;
        assert_eq!(named(&failures(&run, &trace)), OWN, "{around}");
    }
}

/// The key the party sends under, and the one it sent under before.
#[tokio::test(start_paused = true)]
async fn a_key_of_the_party_s_in_an_offer_is_refused() {
    for latest in [false, true] {
        let end = End::under(&[SUITE]).await;
        let first = read(&end.offers()).1;
        end.answered(1, &stated(&crypto("1", &key(SUITE, 7))));
        let again = end.writes("a=ptime:20\r\n", Turn::Offer);
        end.crosses(Dir::Out, &invite(2, true, &again));
        end.answered(2, &stated(&crypto("1", &key(SUITE, 7))));
        let own = if latest { read(&again).1 } else { first };
        let (answering, failed) = reoffered(end, &stated(&crypto("1", &key_of(&own[0])))).await;
        assert!(answering.contains("m=audio 0 ") && !answering.contains("a=crypto"), "{answering}");
        assert_eq!(failed, OWN, "latest: {latest}");
    }
}

/// A line beside it that the party may take is taken, and the fault stands.
#[tokio::test(start_paused = true)]
async fn a_key_of_the_party_s_beside_another_is_passed_over_and_said() {
    let end = End::under(&[SUITE]).await;
    let own = read(&end.offers()).1;
    end.answered(1, &stated(&crypto("1", &key(SUITE, 7))));
    let lines = [crypto("4", &key_of(&own[0])), crypto("5", &key(SUITE, 7))].concat();
    let (answering, failed) = reoffered(end, &stated(&lines)).await;
    assert_eq!(read(&answering).1[0].0, "5", "{answering}");
    assert_eq!(failed, OWN);
}
