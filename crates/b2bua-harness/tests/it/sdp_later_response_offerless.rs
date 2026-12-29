//! A later response to an offerless INVITE whose offer a reliable provisional
//! carried, and whose answer the caller's PRACK carried (RFC 3262 §5), states
//! a description the caller ignores (RFC 3261 §13.2.1: no subsequent offer in
//! any response to the INVITE). From the callee who made that offer, whatever
//! it states, the caller receives the session she holds, the far side of the
//! last completed offer/answer exchange on her dialog, byte for byte; where an
//! offer left toward her after that session, it carries no description (RFC
//! 6337 §3.1.1). A relayed re-INVITE is answered alike. A destination rerouted
//! to behind the provisional answers in a dialog of its own (RFC 3261 §12.1.2),
//! its offer the first there.
//!
//! ```text
//!   INVITE(no offer) → 183(100rel, offer v1) → PRACK(answer) → 200(PRACK)
//!   bob: 200(INVITE) stating v1 or v2     → alice: v1, byte for byte
//!   bob: UPDATE(offer v2) → alice: 488; bob: 200(INVITE) stating v1
//!                                         → alice: no description
//!   bob1: 503; bob2: 200(INVITE, offer)   → alice: his offer, another To-tag
//! ```
//!
//! A test whose party breaks a rule on purpose waives that rule on that party
//! alone, never on the B2BUA.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallFailureResponse, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::{ClientInvite, Dialog, Harness, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::header::{HeaderName, RSeq};
use sip_message::types::SipResponse;

fn body_of(txn: &ServerTxn) -> String {
    String::from_utf8_lossy(txn.request().body()).into_owned()
}

fn described(origin: &str, m: &str) -> String {
    let at = origin.rsplit(' ').next().unwrap_or_default();
    format!("v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 {at}\r\nt=0 0\r\n{m}")
}

fn alice(version: u64, m: &str) -> String {
    described(&format!("alice 1 {version} IN IP4 192.0.2.10"), m)
}

fn bob(version: u64, m: &str) -> String {
    described(&format!("bob 7 {version} IN IP4 192.0.2.20"), m)
}

const AUDIO: &str = "m=audio 10000 RTP/AVP 0\r\n";
const BOB_AUDIO: &str = "m=audio 20000 RTP/AVP 0\r\n";
/// bob's audio moved to another port.
const BOB_MOVED: &str = "m=audio 20004 RTP/AVP 0\r\n";

fn rseq_of(resp: &SipResponse) -> u32 {
    resp.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value()
}

fn waive_on(h: &Harness, rule: &str, party: &str) {
    h.waive(
        WaiverScope::rule(
            rule,
            format!("{party} breaks it on purpose: what the far party receives is what this test asserts"),
        )
        .on_party(party),
    );
}

/// `ok` carries no body, so no description: no `Content-Type` either.
fn assert_no_description(ok: &SipResponse, why: &str) {
    assert_eq!(String::from_utf8_lossy(ok.body()), "", "{why}");
    assert_eq!(ok.raw(HeaderName::ContentType).next(), None, "{why}: no Content-Type");
}

/// The call so far: alice's INVITE, the reliable 183 she was shown, and the
/// callee's server transaction.
struct Early {
    call: ClientInvite,
    shown: SipResponse,
    uas: ServerTxn,
}

/// alice's offerless INVITE with `100rel` reaches `callee`, whose reliable 183
/// offers bob's audio at version 1; it reaches alice as written, and her
/// PRACK answers it.
async fn offered_reliably(
    alice_ua: &scenario_harness::Agent,
    callee: &scenario_harness::Agent,
    through: std::net::SocketAddr,
) -> Early {
    let mut call =
        alice_ua.invite(callee).with_header("Supported", "100rel").through(through).send().await;
    let mut uas = callee.receive("INVITE").await;
    assert_eq!(body_of(&uas), "", "alice's INVITE carries no offer");
    let offer = bob(1, BOB_AUDIO);
    uas.respond(183, "Session Progress").reliable(1).with_sdp(&offer).await;
    let shown = call.expect(183).await;
    assert_eq!(shown.sdp(), Some(offer.as_bytes()), "bob's reliable offer as written");
    let answer = alice(1, AUDIO);
    let (mut prack, _) = call
        .try_prack_carrying(&shown, Some(sdp_body(&answer)))
        .await
        .expect("the 183 is reliable");
    let mut at_callee = callee.receive("PRACK").await;
    assert_eq!(body_of(&at_callee), answer, "alice's answer as written");
    at_callee.respond(200, "OK").await;
    prack.expect(200).await;
    Early { call, shown, uas }
}

fn sdp_body(sdp: &str) -> (String, Vec<u8>) {
    ("application/sdp".to_string(), sdp.as_bytes().to_vec())
}

/// alice hangs up `dialog`; `callee` answers her BYE and the call ends clean.
async fn hang_up(
    h: Harness,
    b2bua: &B2buaSut,
    callee: &scenario_harness::Agent,
    mut dialog: Dialog,
) {
    let mut bye = dialog.bye().await;
    callee.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    assert_eq!(b2bua.cdr_records().len(), 1, "one call record");
    let _report = h.finish().await;
}

/// bob's 2xx to the INVITE repeats his reliable offer, the session alice
/// holds since her PRACK answered it: it reaches her as that offer, byte for
/// byte, and her bare ACK reaches bob bare.
#[tokio::test(start_paused = true)]
async fn a_final_repeating_the_pracked_offer_reaches_the_caller_as_that_offer() {
    let s = B2buaScene::new("sdp-later-offerless-repeat").await;
    let mut early = offered_reliably(&s.alice, &s.bob, s.b2bua.addr).await;
    let offer = bob(1, BOB_AUDIO);
    early.uas.respond(200, "OK").with_sdp(&offer).await;
    let ok = early.call.expect(200).await;
    assert_eq!(String::from_utf8_lossy(ok.body()), offer, "the offer alice answered");
    let dialog = early.call.ack().await;
    let ack = s.bob.receive("ACK").await;
    assert_eq!(body_of(&ack), "", "the exchange closed in the PRACK");
    let B2buaScene { h, bob, b2bua, .. } = s;
    hang_up(h, &b2bua, &bob, dialog).await;
}

/// bob's early UPDATE offer moves his audio, and alice refuses it 488 (RFC
/// 3311 §5.2): she still holds his reliable offer, with an offer sent after
/// it. bob's 2xx to the INVITE repeats that reliable offer, a version below
/// his refused one (RFC 3264 §8, waived on bob), and reaches alice with no
/// description.
#[tokio::test(start_paused = true)]
async fn a_final_after_a_refused_early_offer_carries_no_description() {
    let s = B2buaScene::new("sdp-later-offerless-refused-early-offer").await;
    waive_on(&s.h, "sdp-origin-continuity", "bob");
    let mut early = offered_reliably(&s.alice, &s.bob, s.b2bua.addr).await;
    let moved = bob(2, BOB_MOVED);
    let mut update = early.uas.dialog().request(InDialogMethod::Update, Some(&moved)).await;
    let mut at_alice = s.alice.receive("UPDATE").await;
    assert_eq!(body_of(&at_alice), moved, "bob's UPDATE offer as written");
    at_alice.respond(488, "Not Acceptable Here").await;
    update.expect(488).await;
    early.uas.respond(200, "OK").with_sdp(&bob(1, BOB_AUDIO)).await;
    let ok = early.call.expect(200).await;
    assert_no_description(&ok, "alice holds bob's reliable offer, an offer sent after it");
    let dialog = early.call.ack().await;
    s.bob.receive("ACK").await;
    let B2buaScene { h, bob, b2bua, .. } = s;
    hang_up(h, &b2bua, &bob, dialog).await;
}

/// bob1's reliable 183 offers his audio, alice's PRACK answers it, then bob1
/// refuses the call 503 and the call reroutes to bob2, whose 2xx offers his
/// own session. A second offer in the early dialog is barred (RFC 3261
/// §13.2.1): the 2xx opens a dialog of its own (§12.1.2), where his offer is
/// the first, and alice's ACK answers it.
#[tokio::test(start_paused = true)]
async fn a_final_after_a_reroute_behind_a_reliable_offer_offers_in_a_dialog_of_its_own() {
    let h = Harness::new("sdp-later-offerless-reroute");
    let alice_ua = h.agent("alice", "127.0.0.1:7720").await;
    let bob1 = h.agent("bob1", "127.0.0.1:7721").await;
    let bob2 = h.agent("bob2", "127.0.0.1:7722").await;
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(|_req| {
                let mut r = route_to("127.0.0.1", 7721);
                r.callback_context = Some("reroute-on-failure".into());
                NewCallResponse::Route(r)
            })
            .on_failure(|_req| CallFailureResponse::Route(route_to("127.0.0.1", 7722)))
            .build(),
    );
    let b2bua = B2buaSut::builder(decision).start(&h, "b2bua", "127.0.0.1:7723").await;

    let mut early = offered_reliably(&alice_ua, &bob1, b2bua.addr).await;
    early.uas.respond(503, "Service Unavailable").await;
    bob1.receive("ACK").await;

    let mut uas2 = bob2.receive("INVITE").await;
    assert_eq!(body_of(&uas2), "", "the rerouted INVITE carries no offer");
    let bob2_offer = described("carol 9 1 IN IP4 192.0.2.30", "m=audio 30000 RTP/AVP 0\r\n");
    uas2.respond(200, "OK").with_sdp(&bob2_offer).await;
    let ok = early.call.expect(200).await;
    assert_ne!(ok.to().tag(), early.shown.to().tag(), "the 2xx opens a dialog of its own");
    assert_eq!(ok.sdp(), Some(bob2_offer.as_bytes()), "bob2's offer as written");
    let answer = alice(1, AUDIO);
    let mut dialog = early.call.ack_with(Some(&answer)).await;
    dialog.set_local_cseq(early.call.invite_cseq());
    assert_eq!(body_of(&bob2.receive("ACK").await), answer, "her answer reaches bob2");
    hang_up(h, &b2bua, &bob2, dialog).await;
}

/// The call is established on alice's offer and bob's answer. alice's
/// offerless re-INVITE with `100rel` draws bob's reliable 183 offering his
/// audio moved, at version 2, which her PRACK answers. bob's UPDATE offer at
/// version 3 then moves his audio again and alice refuses it 488 (RFC 3311
/// §5.2). bob's 2xx to the re-INVITE repeats his reliable offer, a version
/// below his refused one (RFC 3264 §8, waived on bob), and reaches alice with
/// no description.
#[tokio::test(start_paused = true)]
async fn a_reinvite_final_after_a_refused_offer_carries_no_description() {
    let s = B2buaScene::new("sdp-later-offerless-reinvite-refused-offer").await;
    waive_on(&s.h, "sdp-origin-continuity", "bob");
    let mut call =
        s.alice.invite(&s.bob).with_sdp(&alice(1, AUDIO)).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&bob(1, BOB_AUDIO)).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut reinvite = alice_dialog
        .send_request(InDialogMethod::Invite)
        .with_header("Supported", "100rel")
        .send()
        .await;
    let mut re_uas = s.bob.receive("INVITE").await;
    assert_eq!(body_of(&re_uas), "", "alice's re-INVITE carries no offer");
    let offer = bob(2, BOB_MOVED);
    re_uas.respond(183, "Session Progress").reliable(1).with_sdp(&offer).await;
    let shown = reinvite.expect(183).await;
    assert_eq!(shown.sdp(), Some(offer.as_bytes()), "bob's reliable offer as written");
    let answer = alice(2, "m=audio 10002 RTP/AVP 0\r\n");
    let mut prack = alice_dialog
        .send_request(InDialogMethod::Prack)
        .with_rack(&format!("{} {} INVITE", rseq_of(&shown), shown.cseq().seq()))
        .with_sdp(&answer)
        .send()
        .await;
    let mut at_bob = s.bob.receive("PRACK").await;
    assert_eq!(body_of(&at_bob), answer, "alice's answer as written");
    at_bob.respond(200, "OK").await;
    prack.expect(200).await;

    let again = bob(3, "m=audio 20008 RTP/AVP 0\r\n");
    let mut update = bob_dialog.request(InDialogMethod::Update, Some(&again)).await;
    let mut at_alice = s.alice.receive("UPDATE").await;
    assert_eq!(body_of(&at_alice), again, "bob's UPDATE offer as written");
    at_alice.respond(488, "Not Acceptable Here").await;
    update.expect(488).await;

    re_uas.respond(200, "OK").with_sdp(&offer).await;
    let ok = reinvite.expect(200).await;
    assert_no_description(&ok, "alice holds bob's reliable offer, an offer sent after it");
    alice_dialog.ack_for(shown.cseq().seq(), None).await;
    s.bob.receive("ACK").await;
    let B2buaScene { h, bob, b2bua, .. } = s;
    hang_up(h, &b2bua, &bob, alice_dialog).await;
}

/// bob's 2xx to the INVITE states his session moved, at version 2, a second
/// offer in a response to the INVITE (RFC 3261 §13.2.1 forbids it, waived on
/// bob): alice receives the reliable offer her PRACK answered, the session she
/// holds, byte for byte.
#[tokio::test(start_paused = true)]
async fn a_final_changing_the_session_reaches_the_caller_as_the_pracked_offer() {
    let s = B2buaScene::new("sdp-later-offerless-changed-final").await;
    waive_on(&s.h, "second-answer-repeats-the-first", "bob");
    let mut early = offered_reliably(&s.alice, &s.bob, s.b2bua.addr).await;
    early.uas.respond(200, "OK").with_sdp(&bob(2, BOB_MOVED)).await;
    let ok = early.call.expect(200).await;
    assert_eq!(
        String::from_utf8_lossy(ok.body()),
        bob(1, BOB_AUDIO),
        "the reliable offer alice answered in her PRACK"
    );
    let dialog = early.call.ack().await;
    s.bob.receive("ACK").await;
    let B2buaScene { h, bob, b2bua, .. } = s;
    hang_up(h, &b2bua, &bob, dialog).await;
}
