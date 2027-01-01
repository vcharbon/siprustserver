//! What a later exchange of a dialog settled stays in force past the
//! INVITE's 2xx (RFC 3261 §13.2.1, RFC 3311 §5), and each dialog is held to
//! its own exchanges alone.

use std::time::Duration;

use pivot_interpreter::Dir;
use scenario_harness::Turn;
use srtp::{Protector, Suite, Unprotector};

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite, message};

const SUITE: Suite = Suite::AeadAes128Gcm;

fn keyed(byte: u8, port: &str) -> String {
    stated(&crypto("1", &key(SUITE, byte))).replace("30000", port)
}

fn update(cseq: u32, body: &str) -> Vec<u8> {
    message("UPDATE sip:x@192.0.2.10 SIP/2.0", &format!("{cseq} UPDATE"), true, body)
}

/// `wire` on the dialog of another callee.
fn of_another(wire: Vec<u8>) -> Vec<u8> {
    String::from_utf8(wire).expect("text").replace("tag=b1", "tag=b2").into_bytes()
}

/// The party's key, changed by its UPDATE before the 2xx, outlives the 2xx
/// that repeats the system's answer to the INVITE.
#[tokio::test(start_paused = true)]
async fn the_party_s_early_change_outlives_the_2xx() {
    let end = End::under(&[SUITE]).await;
    let first = read(&end.offers()).1;
    end.crosses(Dir::In, &answer(183, "1 INVITE", &keyed(7, "30000")));
    let again = end.writes("a=ptime:20\r\n", Turn::Offer);
    let second = read(&again).1;
    end.crosses(Dir::Out, &update(2, &again));
    end.crosses(Dir::In, &answer(200, "2 UPDATE", &keyed(7, "30000")));
    end.answered(1, &keyed(7, "30000"));
    end.talks();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let said = end.taken();
    let mut by = Unprotector::new(key_of(&first[0]), places()).rekeyed(key_of(&second[0])).unwrap();
    let opened = said.iter().filter(|wire| by.unprotect_rtp(&mut wire.to_vec()).is_ok()).count();
    assert!(said.len() >= 10, "{} packets", said.len());
    assert_eq!(opened, said.len(), "under the party's second key");
}

/// The system's key, changed by its UPDATE to the one at `port` before the
/// 2xx, outlives the party's 2xx that repeats its answer to the INVITE; that
/// answer states the key in force, as does the one to a refresh. The party's
/// text in the UPDATE's answer has `extra`.
async fn outlives_the_party_s_2xx(port: &str, extra: &str) {
    let end = End::under(&[SUITE]).await;
    let offer = keyed(7, "30000");
    end.crosses(Dir::In, &invite(1, false, &offer));
    let early = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(183, "1 INVITE", &early));
    let changed = keyed(8, port);
    end.crosses(Dir::In, &update(1, &changed));
    let second = end.writes(extra, Turn::Answer(changed.as_bytes()));
    end.crosses(Dir::Out, &answer(200, "1 UPDATE", &second));
    let last = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(200, "1 INVITE", &last));
    let mut by = Protector::new(key(SUITE, 8), places());
    end.sent((1..=100).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
    end.crosses(Dir::In, &invite(2, true, &changed));
    let own = end.writes(extra, Turn::Answer(changed.as_bytes()));
    end.crosses(Dir::Out, &answer(200, "2 INVITE", &own));
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 100, "heard, {:?}", srtp_of(&run));
    assert_eq!(named(&failures(&run, &trace)), Vec::<String>::new());
    let in_force = &read(&second).1[0].2;
    assert!(read(&last).1[0].2 == *in_force, "the 2xx states another key");
    assert!(read(&own).1[0].2 == *in_force, "the refresh states another key");
}

#[tokio::test(start_paused = true)]
async fn the_system_s_early_change_of_key_outlives_the_2xx() {
    outlives_the_party_s_2xx("30000", "").await;
}

#[tokio::test(start_paused = true)]
async fn the_system_s_early_change_answered_in_another_text_outlives_the_2xx() {
    outlives_the_party_s_2xx("30000", "a=ptime:20\r\n").await;
}

#[tokio::test(start_paused = true)]
async fn the_system_s_early_move_outlives_the_2xx() {
    outlives_the_party_s_2xx("30020", "").await;
}

/// The 2xx of another callee than the one that changed its session settles
/// what it states.
#[tokio::test(start_paused = true)]
async fn the_2xx_of_another_callee_settles_its_own_description() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.crosses(Dir::In, &answer(183, "1 INVITE", &keyed(7, "30000")));
    let offer = keyed(8, "30000");
    end.crosses(Dir::In, &update(1, &offer));
    let own = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(200, "1 UPDATE", &own));
    end.crosses(Dir::In, &of_another(answer(200, "1 INVITE", &keyed(9, "30020"))));
    let mut by = Protector::new(key(SUITE, 9), places());
    end.sent((1..=40).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 40, "heard, {:?}", srtp_of(&run));
    assert_eq!(named(&failures(&run, &trace)), Vec::<String>::new());
}

/// Two callees answer early; the first accepts with no description, and then
/// refreshes its session: it moved nowhere.
#[tokio::test(start_paused = true)]
async fn a_callee_that_refreshes_its_session_did_not_move_from_another_s() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.crosses(Dir::In, &answer(183, "1 INVITE", &keyed(7, "30000")));
    end.crosses(Dir::In, &of_another(answer(183, "1 INVITE", &keyed(8, "30020"))));
    end.answered(1, "");
    let offer = keyed(7, "30000");
    end.crosses(Dir::In, &invite(2, true, &offer));
    let own = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(200, "2 INVITE", &own));
    let (run, trace) = end.ended().await;
    assert_eq!(named(&failures(&run, &trace)), Vec::<String>::new());
}

/// A system that changes its key in an early dialog and goes on under the
/// former one for 4 s ignores its own change.
#[tokio::test(start_paused = true)]
async fn a_key_changed_in_an_early_dialog_is_given_up_at_once() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.crosses(Dir::In, &answer(183, "1 INVITE", &keyed(7, "30000")));
    let offer = keyed(8, "30000");
    end.crosses(Dir::In, &update(1, &offer));
    let own = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(200, "1 UPDATE", &own));
    let mut by = Protector::new(key(SUITE, 7), places());
    end.sent((1..=200).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
    end.crosses(Dir::In, &answer(480, "1 INVITE", ""));
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 25, "heard for 500 ms");
    assert_eq!(named(&failures(&run, &trace)), ["media-not-secured"]);
}
