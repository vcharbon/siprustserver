//! The party's key in each of its answers to one offer: the first is the
//! answer, which its peer may hold it to (RFC 3261 §13.2.1).

use pivot_interpreter::Dir;
use scenario_harness::Turn;
use srtp::Suite;

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite};

const SUITE: Suite = Suite::AeadAes128Gcm;

/// The keys of the party's 183 and 200 to one INVITE, its audio taken at
/// `then` in the second, whose text is another.
async fn keys_of_both_answers(then: &str) -> [String; 2] {
    let end = End::under(&[SUITE]).await;
    let offer = stated(&crypto("1", &key(SUITE, 7)));
    end.crosses(Dir::In, &invite(1, false, &offer));
    let turn = Turn::Answer(offer.as_bytes());
    let keys = [(183, PARTY, ""), (200, then, "a=ptime:20\r\n")].map(|(status, party, extra)| {
        let own = end.writes_at(party, extra, turn);
        end.crosses(Dir::Out, &answer(status, "1 INVITE", &own));
        read(&own).1.remove(0).2
    });
    let (run, _) = end.ended().await;
    assert_eq!(srtp_of(&run).faults, []);
    keys
}

#[tokio::test(start_paused = true)]
async fn an_offer_answered_again_is_answered_under_the_same_key() {
    let [early, last] = keys_of_both_answers(PARTY).await;
    assert!(early == last, "another key for the peer to miss");
}

/// RFC 4568 §7.1.4: another port has another key.
#[tokio::test(start_paused = true)]
async fn one_answered_again_from_another_port_is_answered_under_another_key() {
    let [early, last] = keys_of_both_answers("192.0.2.10:40010").await;
    assert!(early != last, "one key at two ports");
}
