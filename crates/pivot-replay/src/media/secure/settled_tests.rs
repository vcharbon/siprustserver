//! What a later exchange of a dialog settled stays in force past the
//! INVITE's 2xx (RFC 3261 §13.2.1, RFC 3311 §5), and each dialog is held to
//! its own exchanges alone. A refusal undoes what its own request settled and
//! nothing else (RFC 3264 §8).

use std::time::Duration;

use pivot_interpreter::{Carrier, Dir};
use scenario_harness::Turn;
use srtp::{Protector, Suite, Unprotector};

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite, message, sdp};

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

/// The party's UPDATE crosses the system's re-INVITE with no offer, and is
/// accepted before the party refuses that: its key stays.
#[tokio::test(start_paused = true)]
async fn a_refused_reinvite_with_no_offer_leaves_the_party_s_change() {
    let end = End::under(&[SUITE]).await;
    let first = read(&end.offers()).1;
    end.answered(1, &keyed(7, "30000"));
    let again = end.writes("a=ptime:20\r\n", Turn::Offer);
    let second = read(&again).1;
    end.crosses(Dir::Out, &update(2, &again));
    end.crosses(Dir::In, &invite(1, true, ""));
    end.crosses(Dir::In, &answer(200, "2 UPDATE", &keyed(7, "30000")));
    end.crosses(Dir::Out, &answer(491, "1 INVITE", ""));
    end.talks();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let said = end.taken();
    let mut by = Unprotector::new(key_of(&first[0]), places()).rekeyed(key_of(&second[0])).unwrap();
    let opened = said.iter().filter(|wire| by.unprotect_rtp(&mut wire.to_vec()).is_ok()).count();
    assert!(said.len() >= 10, "{} packets", said.len());
    assert_eq!(opened, said.len(), "under the party's second key");
}

/// The party's re-INVITE with no offer, still open once the system's UPDATE to
/// its key 8 is settled; `is_first` where the UPDATE was sent before it.
async fn crossed_by_an_update(is_first: bool) -> End {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.answered(1, &keyed(7, "30000"));
    let mut requests = [(Dir::Out, invite(2, true, "")), (Dir::In, update(1, &keyed(8, "30000")))];
    if is_first {
        requests.reverse();
    }
    requests.iter().for_each(|(dir, wire)| end.crosses(*dir, wire));
    let own = end.carried(Carrier::Response("UPDATE"), &sdp(PARTY, "0", ""));
    end.crosses(Dir::Out, &answer(200, "1 UPDATE", &own));
    end
}

/// The party answers in a `method` the offer the re-INVITE's response made.
fn answers_late(end: &End, method: &str) {
    let own = end.carried(Carrier::Request(method), &sdp(PARTY, "0", ""));
    let first = format!("{method} sip:x@192.0.2.1 SIP/2.0");
    let cseq = if method == "ACK" { 2 } else { 3 };
    end.crosses(Dir::Out, &message(&first, &format!("{cseq} {method}"), true, &own));
}

/// The system goes on under its key `byte`, and all of it is heard.
async fn goes_on_under(end: End, byte: u8) {
    let mut by = Protector::new(key(SUITE, byte), places());
    end.sent((1..=100).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 100, "heard, {:?}", srtp_of(&run));
    assert_eq!(named(&failures(&run, &trace)), Vec::<String>::new());
}

#[tokio::test(start_paused = true)]
async fn a_refused_reinvite_with_no_offer_leaves_the_system_s_change() {
    for is_first in [true, false] {
        let end = crossed_by_an_update(is_first).await;
        end.crosses(Dir::In, &answer(491, "2 INVITE", ""));
        goes_on_under(end, 8).await;
    }
}

/// An offer in the 200 is later than the exchange that came before it,
/// though its INVITE is not; a 183 that is not reliable and states the same
/// makes none (RFC 3261 §13.2.1).
#[tokio::test(start_paused = true)]
async fn a_late_offer_settles_after_the_exchange_its_invite_crossed() {
    let end = crossed_by_an_update(false).await;
    end.crosses(Dir::In, &answer(200, "2 INVITE", &keyed(9, "30000")));
    answers_late(&end, "ACK");
    goes_on_under(end, 9).await;
}

#[tokio::test(start_paused = true)]
async fn a_late_offer_told_before_the_exchange_is_made_in_the_200() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.answered(1, &keyed(7, "30000"));
    end.crosses(Dir::Out, &invite(2, true, ""));
    end.crosses(Dir::In, &answer(183, "2 INVITE", &keyed(9, "30000")));
    end.crosses(Dir::In, &update(1, &keyed(8, "30000")));
    let own = end.carried(Carrier::Response("UPDATE"), &sdp(PARTY, "0", ""));
    end.crosses(Dir::Out, &answer(200, "1 UPDATE", &own));
    end.crosses(Dir::In, &answer(200, "2 INVITE", &keyed(9, "30000")));
    answers_late(&end, "ACK");
    goes_on_under(end, 9).await;
}

/// The re-INVITE refused after its late offer was answered gives back the
/// session that exchange changed, not the one the INVITE found.
#[tokio::test(start_paused = true)]
async fn a_refusal_undoes_the_late_offer_the_prack_answered() {
    for is_first in [true, false] {
        let end = crossed_by_an_update(is_first).await;
        end.crosses(Dir::In, &answer(183, "2 INVITE", &keyed(9, "30000")));
        answers_late(&end, "PRACK");
        end.crosses(Dir::In, &answer(488, "2 INVITE", ""));
        goes_on_under(end, 8).await;
    }
}

/// What a message of no offer/answer exchange states is a capability (RFC
/// 3261 §11.2, §13.2.1): RTP or another key in it changes nothing and fails
/// nothing.
#[tokio::test(start_paused = true)]
async fn a_description_outside_the_exchanges_settles_nothing() {
    for method in ["OPTIONS", "INFO"] {
        for theirs in [sdp(SYSTEM, "0", ""), keyed(9, "30020")] {
            let end = End::under(&[SUITE]).await;
            end.offers();
            end.answered(1, &keyed(7, "30000"));
            let first = format!("{method} sip:x@192.0.2.1 SIP/2.0");
            let (asked, told) = (format!("2 {method}"), format!("1 {method}"));
            end.crosses(Dir::Out, &message(&first, &asked, true, ""));
            end.crosses(Dir::In, &answer(200, &asked, &theirs));
            end.crosses(Dir::In, &message(&first, &told, true, &theirs));
            let own = end.carried(Carrier::Response(method), &sdp(PARTY, "0", ""));
            end.crosses(Dir::Out, &answer(200, &told, &own));
            goes_on_under(end, 7).await;
        }
    }
}

/// The system's re-INVITE is answered early, its UPDATE changes the key again,
/// and the party refuses the re-INVITE: the UPDATE stays.
#[tokio::test(start_paused = true)]
async fn a_refusal_leaves_what_an_update_settled_after_the_early_answer() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.answered(1, &keyed(7, "30000"));
    let own = sdp(PARTY, "0", "");
    end.crosses(Dir::In, &invite(1, true, &keyed(8, "30000")));
    let early = end.carried(Carrier::Response("INVITE"), &own);
    end.crosses(Dir::Out, &answer(183, "1 INVITE", &early));
    end.crosses(Dir::In, &update(2, &keyed(9, "30000")));
    let last = end.carried(Carrier::Response("UPDATE"), &own);
    end.crosses(Dir::Out, &answer(200, "2 UPDATE", &last));
    end.crosses(Dir::Out, &answer(488, "1 INVITE", ""));
    goes_on_under(end, 9).await;
}

/// A `method` of either side on the dialog, its number `cseq`, with `body`.
fn request(method: &str, cseq: u32, body: &str) -> Vec<u8> {
    message(&format!("{method} sip:x@192.0.2.1 SIP/2.0"), &format!("{cseq} {method}"), true, body)
}

/// The offer of a PRACK that `ours` sent, answered past its next PRACK (RFC 3262
/// §5), and the party's or the system's answer to it.
async fn answered_past_the_next_prack(ours: Dir, theirs: Dir) -> (End, String) {
    let end = End::under(&[SUITE]).await;
    let (own, first) = (sdp(PARTY, "0", ""), keyed(7, "30000"));
    let second = stated(&crypto("3", &key(SUITE, 8)));
    let says = |dir, carrier, system_s: &str| match dir {
        Dir::Out => end.carried(carrier, &own),
        Dir::In => system_s.to_string(),
    };
    let (offers, answers) = (Carrier::Request("PRACK"), Carrier::Response("PRACK"));
    end.crosses(ours, &invite(1, false, &says(ours, Carrier::Request("INVITE"), &first)));
    let early = says(theirs, Carrier::Response("INVITE"), &first);
    end.crosses(theirs, &answer(183, "1 INVITE", &early));
    end.crosses(ours, &request("PRACK", 2, &says(ours, offers, &second)));
    end.crosses(theirs, &answer(180, "1 INVITE", ""));
    end.crosses(ours, &request("PRACK", 3, ""));
    let answering = says(theirs, answers, &keyed(8, "30000"));
    end.crosses(theirs, &answer(200, "2 PRACK", &answering));
    end.crosses(theirs, &answer(200, "3 PRACK", ""));
    (end, answering)
}

#[tokio::test(start_paused = true)]
async fn the_system_s_answer_to_a_prack_settles_its_key_past_the_next_prack() {
    let (end, _) = answered_past_the_next_prack(Dir::Out, Dir::In).await;
    goes_on_under(end, 8).await;
}

/// The party answers under the line offered.
#[tokio::test(start_paused = true)]
async fn the_party_answers_a_prack_s_offer_past_the_next_prack() {
    let (end, answering) = answered_past_the_next_prack(Dir::In, Dir::Out).await;
    assert_eq!(read(&answering).1[0].0, "3", "the tag of the line it takes");
    goes_on_under(end, 8).await;
}

/// The 2xx that made the offer of an INVITE with none is sent again after a
/// re-INVITE changed the key, and its ACK with it.
#[tokio::test(start_paused = true)]
async fn a_2xx_that_repeats_its_late_offer_brings_no_key_back() {
    let end = End::under(&[SUITE]).await;
    let (own, late) = (sdp(PARTY, "0", ""), keyed(7, "30000"));
    end.crosses(Dir::Out, &invite(1, false, ""));
    end.answered(1, &late);
    let acked = request("ACK", 1, &end.carried(Carrier::Request("ACK"), &own));
    end.crosses(Dir::Out, &acked);
    end.crosses(Dir::Out, &invite(2, true, &end.carried(Carrier::Request("INVITE"), &own)));
    end.answered(2, &keyed(8, "30000"));
    end.crosses(Dir::Out, &request("ACK", 2, ""));
    end.answered(1, &late);
    end.crosses(Dir::Out, &acked);
    goes_on_under(end, 8).await;
}
