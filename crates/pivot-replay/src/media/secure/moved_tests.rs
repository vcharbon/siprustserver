//! An address that changes with a description (RFC 4568 §7.1.4): whoever
//! moves states a new key, and a rollover counter of 0 under it.

use std::time::Duration;

use pivot_interpreter::Dir;
use scenario_harness::Turn;
use srtp::{Protector, Suite, Unprotector};

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite};

const SUITE: Suite = Suite::AeadAes128Gcm;
const MOVED_PARTY: &str = "192.0.2.10:40010";
/// Ten packets on, the numbering has wrapped.
const NEAR_THE_WRAP: u16 = 65_530;

/// The system's description, its audio at `port` under its key all `byte`.
fn keyed(byte: u8, port: &str) -> String {
    stated(&crypto("1", &key(SUITE, byte))).replace("30000", port)
}

/// What each of `said` was before it was protected under what `by` opens.
fn opened(by: &mut Unprotector, said: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut said = said.to_vec();
    let open = |wire: &mut Vec<u8>| by.unprotect_rtp(wire).expect("under its key").to_vec();
    said.iter_mut().map(open).collect()
}

/// The octets on the wire tell the rollover counter: a receiver takes the
/// first packets of a context at 0 or at 1.
#[tokio::test(start_paused = true)]
async fn a_party_that_moves_counts_its_rollovers_from_zero() {
    let end = End::numbered_from(&[SUITE], NEAR_THE_WRAP).await;
    end.offers();
    end.answered(1, &keyed(7, "30000"));
    end.talks();
    tokio::time::sleep(Duration::from_millis(190)).await;
    let moved = end.writes_at(MOVED_PARTY, "", Turn::Offer);
    end.crosses(Dir::Out, &invite(2, true, &moved));
    end.taken();
    end.answered(2, &keyed(7, "30000"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let said = end.taken();
    assert!(said.len() >= 10, "{} packets", said.len());
    let own = read(&moved).1;
    let plain = opened(&mut Unprotector::new(key_of(&own[0]), places()), &said);
    let mut from_zero = Protector::new(key_of(&own[0]), places());
    for (plain, said) in plain.iter().zip(&said) {
        assert!(protected(&mut from_zero, plain) == *said, "its rollover counter is 0");
    }
}

/// A move answered early and then refused was none: the session goes on
/// under the counter it had once the party changes its key where it was.
#[tokio::test(start_paused = true)]
async fn a_party_whose_move_is_refused_goes_on_counting() {
    let end = End::numbered_from(&[SUITE], NEAR_THE_WRAP).await;
    let first = read(&end.offers()).1;
    end.answered(1, &keyed(7, "30000"));
    end.talks();
    tokio::time::sleep(Duration::from_millis(190)).await;
    let before = end.taken();
    let moved = end.writes_at(MOVED_PARTY, "", Turn::Offer);
    end.crosses(Dir::Out, &invite(2, true, &moved));
    end.crosses(Dir::In, &answer(183, "2 INVITE", &keyed(7, "30000")));
    end.crosses(Dir::In, &answer(488, "2 INVITE", ""));
    let changed = end.writes("a=ptime:20\r\n", Turn::Offer);
    end.crosses(Dir::Out, &invite(3, true, &changed));
    end.answered(3, &keyed(7, "30000"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let said = end.taken();
    assert!(said.len() >= 10, "{} packets", said.len());
    let mut taking = Unprotector::new(key_of(&first[0]), places());
    let mut saying = Protector::new(key_of(&first[0]), places());
    for plain in opened(&mut taking, &before) {
        protected(&mut saying, &plain);
    }
    let own = read(&changed).1;
    let mut saying = saying.rekeyed(key_of(&own[0])).unwrap();
    for (plain, said) in
        opened(&mut taking.rekeyed(key_of(&own[0])).unwrap(), &said).iter().zip(&said)
    {
        assert!(protected(&mut saying, plain) == *said, "its rollover counter is 1");
    }
}

/// The system's re-INVITE of number `cseq`, offering `offer`, accepted.
fn reoffered(end: &End, cseq: u32, offer: &str) {
    end.crosses(Dir::In, &invite(cseq, true, offer));
    let own = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(200, &format!("{cseq} INVITE"), &own));
}

async fn fails_as(end: End) -> Vec<String> {
    let (run, trace) = end.ended().await;
    named(&failures(&run, &trace))
}

const KEPT: &str = "media-key-refused key-kept-on-move";

#[tokio::test(start_paused = true)]
async fn a_system_that_offers_another_address_under_its_key_fails_the_cell() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.answered(1, &keyed(7, "30000"));
    reoffered(&end, 2, &keyed(7, "30020"));
    assert_eq!(fails_as(end).await, [KEPT]);
}

#[tokio::test(start_paused = true)]
async fn a_system_that_answers_from_another_address_under_its_key_fails_the_cell() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.answered(1, &keyed(7, "30000"));
    let again = end.writes("a=ptime:20\r\n", Turn::Offer);
    end.crosses(Dir::Out, &invite(2, true, &again));
    end.answered(2, &keyed(7, "30020"));
    assert_eq!(fails_as(end).await, [KEPT]);
}

/// The key it had at an address is not new there either, once it left it.
#[tokio::test(start_paused = true)]
async fn a_system_that_moves_back_to_its_first_key_fails_the_cell() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.answered(1, &keyed(7, "30000"));
    reoffered(&end, 2, &keyed(8, "30020"));
    reoffered(&end, 3, &keyed(7, "30000"));
    assert_eq!(fails_as(end).await, [KEPT]);
}

/// A new key, at the address it moved to, is what is asked of it; so is the
/// one it stated in an offer that was refused, made again.
#[tokio::test(start_paused = true)]
async fn a_system_that_moves_under_a_new_key_fails_nothing() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.answered(1, &keyed(7, "30000"));
    let offer = keyed(8, "30020");
    end.crosses(Dir::In, &invite(2, true, &offer));
    let own = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(183, "2 INVITE", &own));
    end.crosses(Dir::Out, &answer(491, "2 INVITE", ""));
    reoffered(&end, 3, &offer);
    assert!(fails_as(end).await.is_empty());
}
