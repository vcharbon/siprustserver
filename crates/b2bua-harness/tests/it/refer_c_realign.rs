//! REFER c-realigning scenarios.
//!
//! Builds on the C-leg lifecycle of `refer_allow.rs` by adding the B2BUA-originated
//! re-INVITE to C with no offer (the c-realign re-INVITE, RFC 3725 §4.1 flow I).
//! The charlie UA therefore plays a UAS role for that re-INVITE and offers in
//! its 2xx. The phase then advances to `a-realigning` and the B2BUA fires the
//! a-realign re-INVITE toward A carrying C's offer; the ACK of C's 2xx waits
//! for A's answer and carries it. These scenarios check that a-realign INVITE
//! (its body is C's offer and its Contact carries `leg=a`); the a-realign 200 /
//! merge live in `refer_full_transfer.rs`, and a happy case here answers it
//! only to end the call.
//!
//! The rollback cases (CReject488, CTimeout) drive `begin-termination`, which
//! BYEs all three confirmed legs (alice, bob, charlie).

use std::time::Duration;

use b2bua_harness::{settle_until, stated_by_response, B2buaSut};
use call::TerminationCause;

use crate::common::sdp::apart_from_origin;
use crate::common::transfer::transferee_answers;
use scenario_harness::agent::ServerTxn;
use scenario_harness::{Agent, Dialog, Harness};
use sip_message::generators::InDialogMethod;
use sip_message::header::{Contact, Event, HeaderValue, ParamValue, SubscriptionState};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// The transfer target's answer to its INVITE: its own session, which its
/// later answers on that dialog continue (RFC 3264 §8).
const CHARLIE_FIRST_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// C's offer in its 2xx to the offerless c-realign re-INVITE (sendrecv on C's
/// real port). The a-realign re-INVITE toward A carries this body, not C's
/// held first answer, which would leave A inactive.
const CHARLIE_REALIGN_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// The body of the c-realign re-INVITE: none, C makes the offer.
const OFFERLESS: &str = "";

/// A's answer to the a-realign re-INVITE.
const ALICE_REALIGN_ANSWER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

const CHARLIE_PORT: u16 = 5667;

/// The `X-Api-Call` instruction JSON authorizing a transfer to charlie.
fn x_api_allow_c(extras: &str) -> String {
    format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"127.0.0.1","port":{CHARLIE_PORT}}}{extras}}}"#
    )
}

fn refer_to_charlie() -> String {
    format!("<sip:charlie@127.0.0.1:{CHARLIE_PORT}>")
}

/// Assert a received NOTIFY carries `Event: refer`, the `Subscription-State`
/// `state`, and a sipfrag body containing `frag`.
fn assert_notify(txn: &ServerTxn, state: &str, frag: &str) {
    let req = txn.request();
    assert_eq!(req.method(), "NOTIFY", "expected NOTIFY");
    let event = req.header::<Event>().expect("NOTIFY carries an Event").expect("readable Event");
    assert!(event.is("refer"), "NOTIFY Event: refer, got {:?}", event.token());
    let ss = req
        .header::<SubscriptionState>()
        .expect("NOTIFY carries a Subscription-State")
        .expect("readable Subscription-State");
    assert!(ss.is(state), "subscription-state {:?} should be {state:?}", ss.token());
    let body = String::from_utf8_lossy(req.body());
    assert!(body.contains(frag), "sipfrag body {body:?} should contain {frag:?}");
}

/// The completed transfer releases B; A then hangs up the transferred call
/// and her BYE reaches C.
async fn end_transferred_call(alice_dialog: &mut Dialog, bob: &Agent, charlie: &Agent) {
    bob.receive("BYE").await.respond(200, "OK").await;
    let mut alice_bye = alice_dialog.bye().await;
    charlie.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;
}

/// Assert a re-INVITE carries `body`, a To-tag (a re-INVITE, not the
/// initial INVITE), and a Contact whose URI carries `leg=<leg>`.
fn assert_reinvite(req: &sip_message::SipRequest, body: &str, leg: &str) {
    assert_eq!(req.method(), "INVITE", "expected re-INVITE");
    assert_eq!(
        apart_from_origin(&String::from_utf8_lossy(req.body())),
        apart_from_origin(body),
        "re-INVITE body should equal expected SDP, under the dialog's own o="
    );
    assert!(
        req.to().tag().is_some(),
        "a re-INVITE names its dialog by the To-tag (RFC 3261 §14.1)"
    );
    let contact = req.first::<Contact>().expect("a Contact").expect("readable Contact");
    assert_eq!(
        contact.uri().param("leg").and_then(ParamValue::as_str),
        Some(leg),
        "Contact {} should carry leg={leg}",
        contact.to_wire(),
    );
}

// ── 1. Happy c-realign — re-INVITE C answered 200 → phase a-realigning ──

#[tokio::test]
async fn refer_allow_c_realign_happy() {
    let h = Harness::with_transit_delay("refer-allow-c-realign-happy", 1);
    let alice = h.agent("alice", "127.0.0.1:5931").await;
    let bob = h.agent("bob", "127.0.0.1:5941").await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", 5941)
        .start(&h, "b2bua", "127.0.0.1:5951")
        .await;

    // A↔B established.
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(180, "Ringing").await;
    call.expect(180).await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    // REFER → 202.
    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to_charlie())
        .with_header("X-Api-Call", &x_api_allow_c(""))
        .send()
        .await;
    refer.expect(202).await;

    // NOTIFY 100 active.
    let mut n100 = bob.receive("NOTIFY").await;
    assert_notify(&n100, "active", "SIP/2.0 100 Trying");
    n100.respond(200, "OK").await;

    // C receives initial INVITE (held SDP), rings.
    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(180, "Ringing").await;

    // C answers initial INVITE 200; B2BUA ACKs (it is C's UAC).
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    charlie.receive("ACK").await;

    // NOTIFY 200 terminated (final).
    let mut nterm = bob.receive("NOTIFY").await;
    assert_notify(&nterm, "terminated", "SIP/2.0 200");
    nterm.respond(200, "OK").await;

    let mut c_realign = charlie.receive("INVITE").await;
    assert_reinvite(c_realign.request(), OFFERLESS, "b-2");
    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_OFFER).await;

    let mut a_realign = alice.receive("INVITE").await;
    assert_reinvite(a_realign.request(), CHARLIE_REALIGN_OFFER, "a");

    transferee_answers(&mut a_realign, &alice, &charlie, ALICE_REALIGN_ANSWER).await;
    end_transferred_call(&mut alice_dialog, &bob, &charlie).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── 2. C rejects c-realign re-INVITE (488) → rollback ────────────────────

#[tokio::test]
async fn refer_allow_c_realign_c_reject_488() {
    let h = Harness::with_transit_delay("refer-allow-c-realign-c-reject-488", 1);
    let alice = h.agent("alice", "127.0.0.1:5932").await;
    let bob = h.agent("bob", "127.0.0.1:5942").await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", 5942)
        .start(&h, "b2bua", "127.0.0.1:5952")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(180, "Ringing").await;
    call.expect(180).await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to_charlie())
        .with_header("X-Api-Call", &x_api_allow_c(""))
        .send()
        .await;
    refer.expect(202).await;

    let mut n100 = bob.receive("NOTIFY").await;
    assert_notify(&n100, "active", "SIP/2.0 100 Trying");
    n100.respond(200, "OK").await;

    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    charlie.receive("ACK").await;

    let mut nterm = bob.receive("NOTIFY").await;
    assert_notify(&nterm, "terminated", "SIP/2.0 200");
    nterm.respond(200, "OK").await;

    // C rejects the c-realign re-INVITE with 488; the UAC txn layer auto-ACKs.
    let mut c_realign = charlie.receive("INVITE").await;
    assert_reinvite(c_realign.request(), OFFERLESS, "b-2");
    c_realign.respond(488, "Not Acceptable Here").await;
    charlie.receive("ACK").await;

    // Rollback — begin-termination BYEs alice, bob (b-1) and charlie (b-2).
    alice.receive("BYE").await.respond(200, "OK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    charlie.receive("BYE").await.respond(200, "OK").await;

    let _ = &mut alice_dialog;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── 3. C does not answer the c-realign re-INVITE → 32s watchdog rollback ──
//
// The pending c-realign re-INVITE Timer B (≈32s, the INVITE UAC transaction
// timeout) fires alongside the rule-level `refer_reinvite_answer` watchdog
// (32s); under a paused clock the single advance that crosses 32s trips both,
// and the three BYE 200 round-trips race the re-INVITE/Timer-B retransmits. We
// drive the exact deadline and tolerate the resulting INVITE/CANCEL/BYE
// retransmits; the assertion that all three legs are BYE'd is NOT relaxed.

#[tokio::test(start_paused = true)]
async fn refer_allow_c_realign_c_timeout() {
    let h = Harness::new("refer-allow-c-realign-c-timeout");
    let alice = h.agent("alice", "127.0.0.1:5933").await;
    let bob = h.agent("bob", "127.0.0.1:5943").await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", 5943)
        .start(&h, "b2bua", "127.0.0.1:5953")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(180, "Ringing").await;
    call.expect(180).await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to_charlie())
        .with_header("X-Api-Call", &x_api_allow_c(""))
        .send()
        .await;
    refer.expect(202).await;

    let mut n100 = bob.receive("NOTIFY").await;
    assert_notify(&n100, "active", "SIP/2.0 100 Trying");
    n100.respond(200, "OK").await;

    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    charlie.receive("ACK").await;

    let mut nterm = bob.receive("NOTIFY").await;
    assert_notify(&nterm, "terminated", "SIP/2.0 200");
    nterm.respond(200, "OK").await;

    // Observe the c-realign re-INVITE arrival but never answer it.
    let c_realign = charlie.receive("INVITE").await;
    assert_reinvite(c_realign.request(), OFFERLESS, "b-2");

    // Advance past the 32s refer_reinvite_answer watchdog → rollback.
    h.advance(Duration::from_secs(33)).await;

    // begin-termination BYEs alice + bob + charlie (all confirmed). Tolerate the
    // re-INVITE / CANCEL / BYE retransmits the crossed deadline emits.
    alice
        .receive_tolerating("BYE", &["INVITE", "CANCEL", "OPTIONS"])
        .await
        .respond(200, "OK")
        .await;
    bob.receive_tolerating("BYE", &["INVITE", "CANCEL", "OPTIONS"]).await.respond(200, "OK").await;
    charlie
        .receive_tolerating("BYE", &["INVITE", "CANCEL", "OPTIONS"])
        .await
        .respond(200, "OK")
        .await;

    let _ = &mut alice_dialog;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── 4. C glare re-INVITE during c-realigning → 491, then resume ──────────

#[tokio::test]
async fn refer_allow_c_realign_c_glare() {
    let h = Harness::with_transit_delay("refer-allow-c-realign-c-glare", 1);
    let alice = h.agent("alice", "127.0.0.1:5934").await;
    let bob = h.agent("bob", "127.0.0.1:5944").await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", 5944)
        .start(&h, "b2bua", "127.0.0.1:5954")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(180, "Ringing").await;
    call.expect(180).await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to_charlie())
        .with_header("X-Api-Call", &x_api_allow_c(""))
        .send()
        .await;
    refer.expect(202).await;

    let mut n100 = bob.receive("NOTIFY").await;
    assert_notify(&n100, "active", "SIP/2.0 100 Trying");
    n100.respond(200, "OK").await;

    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    charlie.receive("ACK").await;
    let mut charlie_dialog = charlie_uas.dialog();

    let mut nterm = bob.receive("NOTIFY").await;
    assert_notify(&nterm, "terminated", "SIP/2.0 200");
    nterm.respond(200, "OK").await;

    // Receive the B2BUA's c-realign re-INVITE so we are firmly in c-realigning.
    let mut c_realign = charlie.receive("INVITE").await;
    assert_reinvite(c_realign.request(), OFFERLESS, "b-2");

    // Before answering, C fires its own re-INVITE — glare. B2BUA replies 491.
    let mut c_glare = charlie_dialog
        .send_request(InDialogMethod::Invite)
        .with_sdp(CHARLIE_REALIGN_OFFER)
        .send()
        .await;
    c_glare.expect(491).await;

    // Resume the B2BUA-originated c-realign exchange.
    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_OFFER).await;

    let mut a_realign = alice.receive("INVITE").await;
    assert_reinvite(a_realign.request(), CHARLIE_REALIGN_OFFER, "a");

    transferee_answers(&mut a_realign, &alice, &charlie, ALICE_REALIGN_ANSWER).await;
    end_transferred_call(&mut alice_dialog, &bob, &charlie).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── 5. B's request while the stack joins A and C → 500 with Retry-After ─

/// The party whose re-INVITE the stack is waiting on when B sends his request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaited {
    /// C has not answered the c-realign re-INVITE.
    Target,
    /// C has offered, A has not answered the a-realign re-INVITE.
    Transferee,
}

/// B's INFO, sent while the stack waits on `awaited`, draws 500 with
/// `Retry-After` and reaches neither A nor C: his dialog lives until the
/// stack's BYE, and a 481 would end it at his side (RFC 3261 §12.2.1.2,
/// §21.5.1). The transfer completes, the BYE leaves on his dialog and he
/// answers it 200; the call ends with one CDR.
async fn transferor_request_is_held_off(name: &str, awaited: Awaited) {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer(&bob.addr().ip().to_string(), bob.addr().port())
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to_charlie())
        .with_header("X-Api-Call", &x_api_allow_c(""))
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    charlie.receive("ACK").await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let mut c_realign = charlie.receive("INVITE").await;
    if awaited == Awaited::Target {
        info_draws_retry_later(&mut bob_dialog).await;
    }
    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_OFFER).await;
    let mut a_realign = alice.receive("INVITE").await;
    if awaited == Awaited::Transferee {
        info_draws_retry_later(&mut bob_dialog).await;
    }

    transferee_answers(&mut a_realign, &alice, &charlie, ALICE_REALIGN_ANSWER).await;
    end_transferred_call(&mut alice_dialog, &bob, &charlie).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();

    let relayed = h
        .wire_entries()
        .iter()
        .filter(|e| e.from == b2bua.addr && e.raw.starts_with(b"INFO "))
        .count();
    assert_eq!(relayed, 0, "B's INFO reaches neither A nor C");
    let ends: Vec<_> = b2bua.cdr_records().into_iter().map(|cdr| cdr.termination).collect();
    let [Some(end)] = &ends[..] else { panic!("the call writes one CDR, terminated: {ends:?}") };
    assert_eq!(
        (end.cause, end.by_leg.as_deref()),
        (TerminationCause::RemoteBye, Some("a")),
        "A's hangup of the transferred call ended it"
    );
    let _ = h.finish().await;
}

/// B's INFO draws 500 with `Retry-After: 1`.
async fn info_draws_retry_later(bob_dialog: &mut Dialog) {
    let mut info = bob_dialog
        .send_request(InDialogMethod::Info)
        .with_body("application/dtmf-relay", b"Signal=5\r\nDuration=160\r\n".to_vec())
        .send()
        .await;
    let refused = info.expect(500).await;
    assert_eq!(
        stated_by_response(&refused, "Retry-After").as_deref(),
        Some("1"),
        "the 500 to B's INFO states when to retry (RFC 3261 §20.33)"
    );
}

#[tokio::test(start_paused = true)]
async fn refer_allow_c_realign_b_non_bye() {
    transferor_request_is_held_off("refer-allow-c-realign-b-non-bye", Awaited::Target).await;
}

#[tokio::test(start_paused = true)]
async fn refer_allow_a_realign_b_non_bye() {
    transferor_request_is_held_off("refer-allow-a-realign-b-non-bye", Awaited::Transferee).await;
}

// ── 6. The offer C gives the c-realign reaches A whole ──────────────────

/// C answers the c-realign re-INVITE with a `multipart/mixed` body framing its
/// offer beside another part, stating its MIME framing and the body's role.
/// The a-realign re-INVITE carries that body as C sent it: the same media
/// type, the same lines describing it (RFC 3261 §20.11 / §20.15, RFC 2045 §4).
#[tokio::test]
async fn refer_allow_c_realign_carries_the_offer_whole() {
    let h = Harness::with_transit_delay("refer-allow-c-realign-whole-answer", 1);
    let alice = h.agent("alice", "127.0.0.1:5936").await;
    let bob = h.agent("bob", "127.0.0.1:5946").await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", 5946)
        .start(&h, "b2bua", "127.0.0.1:5956")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to_charlie())
        .with_header("X-Api-Call", &x_api_allow_c(""))
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    charlie.receive("ACK").await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let framed = sip_message::compose_multipart(
        "multipart/mixed",
        &[
            sip_message::MultipartPart::new(
                "application/sdp",
                CHARLIE_REALIGN_OFFER.as_bytes().to_vec(),
            ),
            sip_message::MultipartPart::new("application/vnd.example.data", b"AB".to_vec()),
        ],
    )
    .expect("the offer frames");
    let mut c_realign = charlie.receive("INVITE").await;
    c_realign
        .respond(200, "OK")
        .with_header("MIME-Version", "1.0")
        .with_header("Content-Disposition", "session;handling=required")
        .with_body(&framed.content_type, framed.body.clone())
        .await;

    let mut a_realign = alice.receive("INVITE").await;
    let req = a_realign.request().clone();
    let lines = |name: &str| -> Vec<String> {
        req.raw(sip_message::header::HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(
        lines("Content-Type"),
        std::slice::from_ref(&framed.content_type),
        "C's own media type"
    );
    assert_eq!(lines("MIME-Version"), ["1.0"]);
    assert_eq!(lines("Content-Disposition"), ["session;handling=required"]);
    let body = String::from_utf8_lossy(req.body()).into_owned();
    assert!(body.contains("application/vnd.example.data"), "the body whole: {body}");

    transferee_answers(&mut a_realign, &alice, &charlie, ALICE_REALIGN_ANSWER).await;
    end_transferred_call(&mut alice_dialog, &bob, &charlie).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── 7. A copy of C's first 2xx does not answer the c-realign re-INVITE ──

/// C re-sends the 2xx to the INVITE that dialled it (§13.3.1.4, its ACK in
/// flight) while the c-realign re-INVITE is pending. The copy answers the
/// earlier CSeq, not the re-INVITE (RFC 3261 §12.2.1.2): the realign waits
/// for C's own 2xx to the re-INVITE, and the a-realign re-INVITE toward A
/// carries the offer of that 2xx, never the held first answer. The copy draws its
/// re-ACK (§13.2.2.4): the ACK of that first 2xx, the same datagram.
#[tokio::test(start_paused = true)]
async fn refer_allow_c_realign_ignores_a_copy_of_the_first_2xx() {
    let h = Harness::new("refer-allow-c-realign-first-2xx-copy");
    let alice = h.agent("alice", "127.0.0.1:5938").await;
    let bob = h.agent("bob", "127.0.0.1:5948").await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", 5948)
        .start(&h, "b2bua", "127.0.0.1:5958")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to_charlie())
        .with_header("X-Api-Call", &x_api_allow_c(""))
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    charlie.receive("ACK").await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let mut c_realign = charlie.receive("INVITE").await;
    assert_reinvite(c_realign.request(), OFFERLESS, "b-2");

    let acks_to_charlie = |from: usize| -> Vec<Vec<u8>> {
        h.wire_entries()
            .into_iter()
            .skip(from)
            .filter(|e| {
                e.from == b2bua.addr && e.to == charlie.addr() && e.raw.starts_with(b"ACK ")
            })
            .map(|e| e.raw)
            .collect()
    };
    let first_ack = acks_to_charlie(0);
    let before_copy = h.wire_entries().len();
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    let mut early_to_alice = 0;
    for _ in 0..5 {
        h.advance(Duration::from_millis(100)).await;
        early_to_alice += alice.drain().await;
    }
    assert_eq!(
        early_to_alice, 0,
        "a copy of C's first 2xx answers no c-realign re-INVITE: nothing reaches A \
         before C answers it (got {early_to_alice} datagrams)"
    );
    assert_eq!(first_ack.len(), 1, "C's first 2xx drew one ACK");
    assert_eq!(
        acks_to_charlie(before_copy),
        first_ack,
        "the copy of C's first 2xx is re-ACKed with the ACK that 2xx drew (RFC 3261 §13.2.2.4)"
    );
    charlie.drain().await;

    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_OFFER).await;

    let mut a_realign = alice.receive("INVITE").await;
    assert_reinvite(a_realign.request(), CHARLIE_REALIGN_OFFER, "a");

    transferee_answers(&mut a_realign, &alice, &charlie, ALICE_REALIGN_ANSWER).await;
    end_transferred_call(&mut alice_dialog, &bob, &charlie).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── 8. A copy of A's earlier 2xx does not answer the a-realign re-INVITE ──

/// B's re-offer, relayed to A before the transfer: B's session one version up.
const BOB_REOFFER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// A's answer to B's relayed re-offer: her session one version up.
const ALICE_REANSWER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// A's answer to the a-realign re-INVITE, continuing her session after
/// [`ALICE_REANSWER`].
const ALICE_LATER_REALIGN_ANSWER: &str = "v=0\r\no=alice 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// A re-sends the 2xx to an earlier INVITE on her dialog (B's re-INVITE the
/// B2BUA relayed to her, §13.3.1.4, its ACK in flight) while the a-realign
/// re-INVITE is pending. The copy answers that earlier CSeq, not the
/// a-realign (RFC 3261 §12.2.1.2): nothing reaches B or C, the copy draws the
/// ACK its 2xx drew (§13.2.2.4), and the transfer completes on A's own answer
/// to the a-realign.
#[tokio::test(start_paused = true)]
async fn refer_allow_a_realign_ignores_a_copy_of_an_earlier_2xx() {
    let h = Harness::new("refer-allow-a-realign-earlier-2xx-copy");
    let alice = h.agent("alice", "127.0.0.1:5939").await;
    let bob = h.agent("bob", "127.0.0.1:5949").await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", 5949)
        .start(&h, "b2bua", "127.0.0.1:5959")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let mut bob_reinvite = bob_dialog.request(InDialogMethod::Invite, Some(BOB_REOFFER)).await;
    let mut alice_earlier = alice.receive("INVITE").await;
    alice_earlier.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
    bob_reinvite.expect(200).await;
    bob_dialog.ack(None).await;
    alice.receive("ACK").await;

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to_charlie())
        .with_header("X-Api-Call", &x_api_allow_c(""))
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    charlie.receive("ACK").await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    let mut c_realign = charlie.receive("INVITE").await;
    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_OFFER).await;
    let mut a_realign = alice.receive("INVITE").await;
    assert_reinvite(a_realign.request(), CHARLIE_REALIGN_OFFER, "a");

    let acks_to_alice = |from: usize| -> Vec<Vec<u8>> {
        h.wire_entries()
            .into_iter()
            .skip(from)
            .filter(|e| e.from == b2bua.addr && e.to == alice.addr() && e.raw.starts_with(b"ACK "))
            .map(|e| e.raw)
            .collect()
    };
    let earlier_ack = acks_to_alice(0);
    let before_copy = h.wire_entries().len();
    alice_earlier.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
    let mut heard = 0;
    for _ in 0..5 {
        h.advance(Duration::from_millis(100)).await;
        heard += bob.drain().await + charlie.drain().await;
    }
    assert_eq!(
        heard, 0,
        "a copy of A's earlier 2xx answers no a-realign re-INVITE: nothing reaches B or C \
         before A answers it (got {heard} datagrams)"
    );
    assert_eq!(earlier_ack.len(), 1, "A's 2xx to the relayed re-INVITE drew one ACK");
    assert_eq!(
        acks_to_alice(before_copy),
        earlier_ack,
        "the copy of A's earlier 2xx is re-ACKed with the ACK that 2xx drew (RFC 3261 §13.2.2.4)"
    );
    alice.drain().await;

    transferee_answers(&mut a_realign, &alice, &charlie, ALICE_LATER_REALIGN_ANSWER).await;
    end_transferred_call(&mut alice_dialog, &bob, &charlie).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
