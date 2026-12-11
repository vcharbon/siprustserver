//! The m-lines of an answer on a restated session (RFC 3264 §6): an answer
//! reaches its offerer with exactly the m-lines of the offer it answers, where
//! the B2BUA restates the answer, its author no longer continuing the `o=`
//! line the offerer holds (RFC 3264 §8), or restated the offer. A larger offer
//! that reached a party first and was refused (RFC 3261 §14.1) adds none. A
//! final after a reliable provisional answered carries no description where
//! an offer left toward the offerer after that answer, open or refused (RFC
//! 3264 §8, RFC 6337 §3.1.1).
//!
//! A test whose party breaks its own origin's continuity on purpose waives
//! `sdp-origin-continuity` on that party alone, never on the B2BUA.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{settle_until, stated_by_response, B2buaScene, B2buaSut, BOB_PORT};
use scenario_harness::{
    Agent, Dialog, Harness, InDialogTxn, ServerTxn, WaiverScope, SIMULATED_TRANSIT_DELAY_MS,
};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::sniff;
use sip_message::types::SipResponse;
use sip_net_testkit::SendDelay;

fn body_of(txn: &ServerTxn) -> String {
    String::from_utf8_lossy(txn.request().body()).into_owned()
}

/// A description under the `o=` value `origin`, its media at the origin's
/// address, with `m` its media sections.
fn described(origin: &str, m: &str) -> String {
    let at = origin.rsplit(' ').next().unwrap_or_default();
    format!("v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 {at}\r\nt=0 0\r\n{m}")
}

fn audio(port: u16) -> String {
    format!("m=audio {port} RTP/AVP 0\r\n")
}

fn video(port: u16) -> String {
    format!("m=video {port} RTP/AVP 96\r\n")
}

fn alice(version: u64, m: &str) -> String {
    described(&format!("alice 1 {version} IN IP4 192.0.2.10"), m)
}

fn bob(version: u64, m: &str) -> String {
    described(&format!("bob 7 {version} IN IP4 192.0.2.20"), m)
}

/// `party` breaks its own origin's continuity on purpose: the finding on it
/// must be raised, and it is the only one waived.
fn waive_breaks_of(h: &Harness, party: &str) {
    h.waive(
        WaiverScope::rule(
            "sdp-origin-continuity",
            format!(
                "{party} breaks its own origin's continuity: what the far party receives of it \
                 is what this test asserts"
            ),
        )
        .on_party(party),
    );
}

/// alice offers `offer`, bob answers `answer`, each relayed as written; alice
/// ACKs: her dialog and his.
async fn establish(s: &B2buaScene, offer: &str, answer: &str) -> (Dialog, Dialog) {
    let mut call = s.alice.invite(&s.bob).with_sdp(offer).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(body_of(&uas), offer, "the initial offer relays as written");
    uas.respond(200, "OK").with_sdp(answer).await;
    let ok = call.expect(200).await;
    assert_eq!(ok.sdp(), Some(answer.as_bytes()), "the answer relays as written");
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    (alice_dialog, uas.dialog())
}

/// The party on `from` re-offers `offer`; `answerer` receives `expected` and
/// answers `answer`, which the offerer receives as `answered`; the offerer
/// ACKs.
async fn reinvite(
    from: &mut Dialog,
    answerer: &Agent,
    (offer, expected): (&str, &str),
    (answer, answered): (&str, &str),
) {
    let mut txn = from.request(InDialogMethod::Invite, Some(offer)).await;
    let mut at = answerer.receive("INVITE").await;
    assert_eq!(body_of(&at), expected, "the re-offer as the far party receives it");
    at.respond(200, "OK").with_sdp(answer).await;
    let ok = txn.expect(200).await;
    assert_eq!(ok.sdp(), Some(answered.as_bytes()), "the answer as the offerer receives it");
    from.ack(None).await;
    answerer.receive("ACK").await;
}

/// The party on `from` re-offers `offer`; `refuser` receives `expected` and
/// refuses it 488, which reaches the offerer: the session stays as it was
/// (RFC 3261 §14.1).
async fn refused(from: &mut Dialog, refuser: &Agent, offer: &str, expected: &str) {
    let mut txn = from.request(InDialogMethod::Invite, Some(offer)).await;
    let mut at = refuser.receive("INVITE").await;
    assert_eq!(body_of(&at), expected, "the refused re-offer as the far party receives it");
    at.respond(488, "Not Acceptable Here").await;
    txn.expect(488).await;
}

async fn hang_up(s: B2buaScene, mut alice_dialog: Dialog) {
    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one call record");
    s.finish().await;
}

/// bob re-offers below his version, so alice holds his session restated as
/// version 6. His audio+video re-offer reaches her as version 7 and she
/// refuses it 488. alice then re-offers audio alone; bob's answer reaches her
/// restated as version 8, with her offer's one m-line.
#[tokio::test(start_paused = true)]
async fn a_restated_answer_after_a_refused_larger_offer_carries_the_offers_m_lines() {
    let s = B2buaScene::new("sdp-restated-answer-after-a-refused-offer").await;
    waive_breaks_of(&s.h, "bob");
    let (mut alice_dialog, mut bob_dialog) =
        establish(&s, &alice(1, &audio(10000)), &bob(5, &audio(20000))).await;

    let lower = bob(4, &audio(20002));
    let a2 = alice(2, &audio(10002));
    reinvite(&mut bob_dialog, &s.alice, (&lower, &bob(6, &audio(20002))), (&a2, &a2)).await;

    let larger = bob(5, &(audio(20004) + &video(20006)));
    refused(&mut bob_dialog, &s.alice, &larger, &bob(7, &(audio(20004) + &video(20006)))).await;

    let a3 = alice(3, &audio(10004));
    let answer = bob(6, &audio(20008));
    reinvite(&mut alice_dialog, &s.bob, (&a3, &a3), (&answer, &bob(8, &audio(20008)))).await;
    hang_up(s, alice_dialog).await;
}

/// bob's audio+video re-offer, his version 2, reaches alice as written and she
/// refuses it 488. alice then re-offers audio alone, and bob answers at
/// version 2 again, the version his refused offer stated over another
/// description: alice receives his answer restated as version 3, with her
/// offer's one m-line.
#[tokio::test(start_paused = true)]
async fn an_answer_reusing_a_refused_offers_version_carries_the_offers_m_lines() {
    let s = B2buaScene::new("sdp-restated-answer-reusing-a-refused-version").await;
    waive_breaks_of(&s.h, "bob");
    let (mut alice_dialog, mut bob_dialog) =
        establish(&s, &alice(1, &audio(10000)), &bob(1, &audio(20000))).await;

    let larger = bob(2, &(audio(20002) + &video(20004)));
    refused(&mut bob_dialog, &s.alice, &larger, &larger).await;

    let a2 = alice(2, &audio(10002));
    let answer = bob(2, &audio(20006));
    reinvite(&mut alice_dialog, &s.bob, (&a2, &a2), (&answer, &bob(3, &audio(20006)))).await;
    hang_up(s, alice_dialog).await;
}

/// bob re-offers below his version, so alice holds his session restated. His
/// audio+video re-offer reaches her restated and she refuses it 488. bob then
/// re-offers audio alone, without the video m-line of his refused offer, which
/// is no step of his session (RFC 3264 §8): alice receives it restated as
/// version 8 with the video m-line at port 0, and her answer reaches bob with
/// his offer's one m-line.
#[tokio::test(start_paused = true)]
async fn an_answer_to_a_smaller_offer_after_a_refused_larger_one_carries_its_m_lines() {
    let s = B2buaScene::new("sdp-answer-to-a-smaller-offer-after-a-refused-one").await;
    waive_breaks_of(&s.h, "bob");
    let (alice_dialog, mut bob_dialog) =
        establish(&s, &alice(1, &audio(10000)), &bob(5, &audio(20000))).await;

    let lower = bob(4, &audio(20002));
    let a2 = alice(2, &audio(10002));
    reinvite(&mut bob_dialog, &s.alice, (&lower, &bob(6, &audio(20002))), (&a2, &a2)).await;

    let larger = bob(5, &(audio(20004) + &video(20006)));
    refused(&mut bob_dialog, &s.alice, &larger, &bob(7, &(audio(20004) + &video(20006)))).await;

    let smaller = bob(6, &audio(20008));
    let restated = bob(8, &(audio(20008) + &video(0)));
    let a3 = alice(3, &(audio(10008) + &video(0)));
    let answered = alice(3, &audio(10008));
    reinvite(&mut bob_dialog, &s.alice, (&smaller, &restated), (&a3, &answered)).await;
    hang_up(s, alice_dialog).await;
}

/// The fabric holds bob's 2xx to a re-INVITE that repeats `answer_origin`'s
/// answer back [`HELD`]: it reaches the stack after the request bob sends once
/// he answered.
fn hold_bobs_final_repeating(answer_origin: &'static str) -> SendDelay {
    let first = AtomicBool::new(false);
    Arc::new(move |src: SocketAddr, _dst, raw: &[u8]| {
        let id = sniff::identity(raw);
        (src.port() == BOB_PORT
            && id.status.is_some_and(|s| (200..300).contains(&s))
            && id.cseq_method == Some("INVITE")
            && raw.windows(answer_origin.len()).any(|w| w == answer_origin.as_bytes())
            && !first.swap(true, Ordering::SeqCst))
        .then_some(HELD)
    })
}

/// How long the fabric holds bob's final: past his next request's arrival at
/// the stack, short enough that the ACK reaches him inside T1.
const HELD: Duration = Duration::from_millis(SIMULATED_TRANSIT_DELAY_MS / 2);

/// alice re-offers audio alone with `100rel`; bob answers in a reliable 183,
/// which alice PRACKs, and repeats his answer in his 200, which the fabric
/// holds. His audio+video UPDATE offer, legal once the reliable answer is
/// PRACKed (RFC 3311 §5.1), reaches the stack first and alice as written; she
/// holds it open. bob's 200 then reaches alice with no description: she holds
/// bob's reliable answer, an offer sent after it (RFC 3264 §8, RFC 6337
/// §3.1.1). She then answers his UPDATE.
#[tokio::test(start_paused = true)]
async fn a_final_crossed_by_the_answerers_open_offer_carries_no_description() {
    let s = final_crossed_by_a_larger_offer("sdp-restated-final-crossed-by-a-larger-offer").await;
    assert_no_description(&s.ok);
    let a3 = alice(3, &(audio(10002) + &video(10004)));
    let CrossedFinal { s, alice_dialog, mut update, mut alice_update, .. } = s;
    alice_update.respond(200, "OK").with_sdp(&a3).await;
    let answered = update.expect(200).await;
    assert_eq!(answered.sdp(), Some(a3.as_bytes()), "alice's answer as written");
    hang_up(s, alice_dialog).await;
}

/// The same call, alice refusing bob's UPDATE offer 488 once his 200 reached
/// her: that 200 still carries no description, the refused offer having been
/// sent after the answer she holds.
#[tokio::test(start_paused = true)]
async fn a_final_crossed_by_an_offer_refused_after_it_carries_no_description() {
    let s = final_crossed_by_a_larger_offer("sdp-restated-final-crossed-by-a-refused-offer").await;
    assert_no_description(&s.ok);
    let CrossedFinal { s, alice_dialog, mut update, mut alice_update, .. } = s;
    alice_update.respond(488, "Not Acceptable Here").await;
    update.expect(488).await;
    hang_up(s, alice_dialog).await;
}

/// `ok` carries no body, so no description: no `Content-Type` either.
fn assert_no_description(ok: &SipResponse) {
    assert_eq!(String::from_utf8_lossy(ok.body()), "", "no description");
    assert_eq!(ok.raw(HeaderName::ContentType).next(), None, "no Content-Type");
}

/// The call [`final_crossed_by_a_larger_offer`] leaves: alice's 200 to her
/// re-INVITE, ACKed, with bob's UPDATE offer open at her.
struct CrossedFinal {
    s: B2buaScene,
    alice_dialog: Dialog,
    ok: SipResponse,
    update: InDialogTxn,
    alice_update: ServerTxn,
}

/// alice re-offers audio alone with `100rel`; bob answers in a reliable 183,
/// which alice PRACKs, and repeats his answer in his 200, which the fabric
/// holds. His audio+video UPDATE offer reaches the stack first and alice as
/// written; she holds it open, then receives bob's 200 and ACKs it.
async fn final_crossed_by_a_larger_offer(name: &str) -> CrossedFinal {
    const ANSWER_ORIGIN: &str = "o=bob 7 2 IN IP4 192.0.2.20";
    let h = Harness::with_transit_delay_and_send_delay(
        name,
        SIMULATED_TRANSIT_DELAY_MS,
        hold_bobs_final_repeating(ANSWER_ORIGIN),
    );
    let s = B2buaScene::on_harness(h, |bob| B2buaSut::route_all_to("127.0.0.1", bob)).await;
    let (mut alice_dialog, mut bob_dialog) =
        establish(&s, &alice(1, &audio(10000)), &bob(1, &audio(20000))).await;

    let a2 = alice(2, &audio(10002));
    let mut reinvite = alice_dialog
        .send_request(InDialogMethod::Invite)
        .with_header("Supported", "100rel")
        .with_sdp(&a2)
        .send()
        .await;
    let cseq = reinvite.sent_invite().expect("the re-INVITE alice just sent").cseq().seq();
    let mut at_bob = s.bob.receive("INVITE").await;
    assert_eq!(body_of(&at_bob), a2, "alice's re-offer as written");
    let b2 = bob(2, &audio(20002));
    at_bob.respond(183, "Session Progress").reliable(1).with_sdp(&b2).await;
    let early = reinvite.expect(183).await;
    assert_eq!(early.sdp(), Some(b2.as_bytes()), "bob's reliable answer as written");
    let rseq = stated_by_response(&early, "RSeq").expect("a reliable 183");
    let mut prack = alice_dialog
        .send_request(InDialogMethod::Prack)
        .with_rack(&format!("{rseq} {cseq} INVITE"))
        .send()
        .await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    at_bob.respond(200, "OK").with_sdp(&b2).await;
    let larger = bob(3, &(audio(20002) + &video(20004)));
    let update = bob_dialog.request(InDialogMethod::Update, Some(&larger)).await;
    let alice_update = s.alice.receive("UPDATE").await;
    assert_eq!(body_of(&alice_update), larger, "bob's UPDATE offer as written");

    let ok = reinvite.expect(200).await;
    alice_dialog.ack_for(cseq, None).await;
    s.bob.receive("ACK").await;
    CrossedFinal { s, alice_dialog, ok, update, alice_update }
}
