//! No key of the party's is stated again once it gave it up, and none it
//! has in force is given up by a description that repeats another: a key
//! that served twice from a counter of 0 spends its packet indices twice
//! (RFC 3711 §9.1).

use std::time::Duration;

use pivot_interpreter::Dir;
use scenario_harness::Turn;
use srtp::{Suite, Unprotector};

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite};

const SUITE: Suite = Suite::AeadAes128Gcm;
const OTHER: Suite = Suite::AesCm128HmacSha1_80;

fn keyed(byte: u8) -> String {
    stated(&crypto("1", &key(SUITE, byte)))
}

/// The system offers one suite, the other, and the first again: the party's
/// key of the first is another the second time.
#[tokio::test(start_paused = true)]
async fn a_suite_taken_again_has_another_key() {
    let end = End::numbered_from(&[SUITE, OTHER], 65_530).await;
    let of = |suite, byte| stated(&crypto("1", &key(suite, byte)));
    let mut keys = Vec::new();
    for (cseq, offer) in [(1, of(SUITE, 7)), (2, of(OTHER, 8)), (3, of(SUITE, 9))] {
        end.crosses(Dir::In, &invite(cseq, cseq > 1, &offer));
        let own = end.writes("", Turn::Answer(offer.as_bytes()));
        end.crosses(Dir::Out, &answer(200, &format!("{cseq} INVITE"), &own));
        keys.push(read(&own).1.remove(0));
        if cseq == 1 {
            end.talks();
            tokio::time::sleep(Duration::from_millis(190)).await;
            end.taken();
        }
    }
    assert!(keys[0].2 != keys[2].2, "a key that served is stated anew");
    tokio::time::sleep(Duration::from_millis(400)).await;
    let said = end.taken();
    let mut by = Unprotector::new(key_of(&keys[2]), places());
    let opened = said.iter().filter(|wire| by.unprotect_rtp(&mut wire.to_vec()).is_ok()).count();
    assert!(said.len() >= 10 && opened == said.len(), "{opened} of {} under it", said.len());
}

/// A re-INVITE the party answers early from two ports and then refuses: its
/// first description again, and its answer from the first of those ports.
async fn refused_after_two_early_answers() -> (End, [String; 2]) {
    let end = End::under(&[SUITE]).await;
    let first = end.offers();
    end.answered(1, &keyed(7));
    let offer = keyed(8);
    end.crosses(Dir::In, &invite(2, true, &offer));
    let early = ["192.0.2.10:40010", "192.0.2.10:40020"].map(|party| {
        let own = end.writes_at(party, "", Turn::Answer(offer.as_bytes()));
        end.crosses(Dir::Out, &answer(183, "2 INVITE", &own));
        own
    });
    end.crosses(Dir::Out, &answer(488, "2 INVITE", ""));
    let [early, _] = early;
    (end, [first, early])
}

#[tokio::test(start_paused = true)]
async fn two_early_answers_refused_leave_the_first_key_in_force() {
    let (end, [first, _]) = refused_after_two_early_answers().await;
    assert!(read(&end.writes("", Turn::Offer)).1 == read(&first).1, "another key in force");
}

#[tokio::test(start_paused = true)]
async fn a_key_of_a_refused_exchange_is_not_stated_again() {
    let (end, [_, early]) = refused_after_two_early_answers().await;
    let then = end.writes_at("192.0.2.10:40010", "", Turn::Offer);
    assert!(read(&then).1[0].2 != read(&early).1[0].2, "a key that served is stated anew");
}

/// The 2xx differs from the 183 by an attribute, and a refresh repeats the
/// 2xx's description: one key in the three.
#[tokio::test(start_paused = true)]
async fn a_refresh_with_the_description_of_the_2xx_keeps_its_key() {
    let end = End::under(&[SUITE]).await;
    let offer = keyed(7);
    end.crosses(Dir::In, &invite(1, false, &offer));
    let turn = Turn::Answer(offer.as_bytes());
    let early = end.writes("", turn);
    end.crosses(Dir::Out, &answer(183, "1 INVITE", &early));
    let last = end.writes("a=ptime:20\r\n", turn);
    end.crosses(Dir::Out, &answer(200, "1 INVITE", &last));
    let refresh = end.writes("a=ptime:20\r\n", Turn::Offer);
    assert!(read(&last).1[0].2 == read(&refresh).1[0].2, "another key for one description");
}
