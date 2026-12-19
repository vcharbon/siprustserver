//! **RFC 3262 §5 — the PRACK of a reliable provisional that carried an offer
//! carries the answer.** Where this stack PRACKs a provisional it showed to
//! no one and no party gives an answer, its own PRACK answers the offer
//! rejecting every stream (RFC 3264 §6) — never a bodiless PRACK that leaves
//! the offer unanswered. That answer opens the session its dialog carries:
//! what another party describes there later continues it (RFC 3264 §8).

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Harness, WaiverScope};
use sip_message::generators::InDialogMethod;

/// The callee's offer, in its reliable 183 to an offerless INVITE.
const BOB_OFFER: &str = "v=0\r\no=bob 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\nm=video 20002 RTP/AVP 96\r\n";

/// The callee's one-stream session, its first two versions.
const BOB_V1: &str = "v=0\r\no=bob 202 1 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const BOB_V2: &str = "v=0\r\no=bob 202 2 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// The caller's one-stream session, its first three versions.
const ALICE_V1: &str = "v=0\r\no=alice 101 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ALICE_V2: &str = "v=0\r\no=alice 101 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ALICE_V3: &str = "v=0\r\no=alice 101 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// Asserts that `received`, the bodies one party received on a dialog in
/// order, describe one session: those that carry a description state one
/// origin identity, each version one above the last (RFC 3264 §8).
fn assert_one_session(received: &[&[u8]]) {
    let origins: Vec<_> = received
        .iter()
        .filter(|body| !body.is_empty())
        .map(|body| sip_message::parse_origin(body).expect("a readable o= line"))
        .collect();
    for (held, next) in origins.iter().zip(origins.iter().skip(1)) {
        assert!(
            next.identifies_same_session(held)
                && held.session_version.checked_add(1) == Some(next.session_version),
            "`o={}` follows `o={}` on one dialog",
            next.value(),
            held.value(),
        );
    }
}

/// `authored` under the `o=` value `origin`, every other line as written.
fn continued(authored: &str, origin: &str) -> String {
    let o_line = authored.split("\r\n").find(|l| l.starts_with("o=")).expect("an o= line");
    authored.replacen(o_line, &format!("o={origin}"), 1)
}

/// The `o=` value of `body` with its version replaced by `version`.
fn origin_at(body: &[u8], version: u64) -> String {
    let o = sip_message::parse_origin(body).expect("a readable o= line");
    format!(
        "{} {} {version} {} {} {}",
        o.username, o.session_id, o.nettype, o.addrtype, o.unicast_address
    )
}

/// A decision that DECLARES `Supported: 100rel` toward the originated face, so
/// the callee answers reliably although the caller offered nothing.
fn decision_offering_100rel_toward_bob(port: u16) -> Arc<ScriptedDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| {
                let mut r = route_to("127.0.0.1", port);
                r.features.advertise_capabilities =
                    Some(call::features::AdvertiseCapabilitiesFeature {
                        toward_originator: None,
                        toward_originated: Some(call::features::AdvertisedCapabilities {
                            allow: None,
                            supported: Some(vec!["100rel".to_string()]),
                            accept: None,
                        }),
                        by_kind: Vec::new(),
                    });
                NewCallResponse::Route(r)
            })
            .build(),
    )
}

/// The caller sends an offerless INVITE offering no `100rel`; the declaration
/// offers it to bob, whose reliable 183 carries the offer. The caller is shown
/// an ordinary 183 and PRACKs nothing; this stack's own PRACK answers bob's
/// offer with every stream rejected.
#[tokio::test(start_paused = true)]
async fn the_stacks_own_prack_answers_an_unshown_offer_rejecting_every_stream() {
    let h = Harness::with_transit_delay("b2bua-prack-rejects-unanswered-offer", 0);
    let alice = h.agent("alice", "127.0.0.1:7570").await;
    let bob = h.agent("bob", "127.0.0.1:7571").await;
    let b2bua = B2buaSut::builder(decision_offering_100rel_toward_bob(7571))
        .start(&h, "b2bua", "127.0.0.1:7572")
        .await;

    let mut call = alice.invite(&bob).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(4711).with_sdp(BOB_OFFER).await;
    call.expect(183).await;
    let mut prack = bob.receive("PRACK").await;
    let answer = String::from_utf8_lossy(prack.request().body()).to_string();
    let media: Vec<&str> = answer.split("\r\n").filter(|l| l.starts_with("m=")).collect();
    assert_eq!(media.len(), 2, "the PRACK answers each stream of the offer: {answer:?}");
    assert!(
        media.iter().all(|m| m.split(' ').nth(1) == Some("0")),
        "every stream rejected, port 0: {media:?}"
    );
    prack.respond(200, "OK").await;

    uas.respond(486, "Busy Here").await;
    bob.receive("ACK").await;
    call.expect(486).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// The same opening, answered: this stack's own PRACK opened the session
/// bob's dialog carries, his 200 repeats his description, and the caller's
/// ACK answers it on her side alone. Her re-INVITE then reaches bob under the
/// origin that PRACK stated, one version up, and his answer reaches her as he
/// wrote it.
#[tokio::test(start_paused = true)]
async fn a_later_offer_continues_the_session_the_stacks_own_prack_opened() {
    let h = Harness::with_transit_delay("b2bua-prack-answer-opens-the-session", 1);
    let alice = h.agent("alice", "127.0.0.1:7580").await;
    let bob = h.agent("bob", "127.0.0.1:7581").await;
    let b2bua = B2buaSut::builder(decision_offering_100rel_toward_bob(7581))
        .start(&h, "b2bua", "127.0.0.1:7582")
        .await;

    let mut call = alice.invite(&bob).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(4711).with_sdp(BOB_V1).await;
    call.expect(183).await;
    let mut prack = bob.receive("PRACK").await;
    let opened = sip_message::parse_origin(prack.request().body()).expect("the PRACK's o= line");
    let next = origin_at(prack.request().body(), opened.session_version + 1);
    prack.respond(200, "OK").await;

    uas.respond(200, "OK").with_sdp(BOB_V1).await;
    let ok = call.expect(200).await;
    assert_eq!(String::from_utf8_lossy(ok.body()), BOB_V1);
    let mut alice_dialog = call.ack_with(Some(ALICE_V1)).await;
    let ack = bob.receive("ACK").await;
    assert!(ack.request().body().is_empty(), "the PRACK answered bob's offer: a bare ACK");

    let mut reinvite = alice_dialog.request(InDialogMethod::Invite, Some(ALICE_V2)).await;
    let mut at_bob = bob.receive("INVITE").await;
    assert_eq!(
        String::from_utf8_lossy(at_bob.request().body()),
        continued(ALICE_V2, &next),
        "the caller's offer reaches bob under the session his dialog carries, one version up",
    );
    at_bob.respond(200, "OK").with_sdp(BOB_V2).await;
    let ok = reinvite.expect(200).await;
    assert_eq!(String::from_utf8_lossy(ok.body()), BOB_V2);
    alice_dialog.ack(None).await;
    bob.receive("ACK").await;

    let mut bye = alice_dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// On an answered call the caller sends an offerless re-INVITE offering no
/// `100rel`; bob's reliable 183 carries his offer, and this stack's own PRACK
/// answers it on his confirmed dialog as the next version of the session that
/// dialog carries, the caller's. Everything bob receives there afterwards,
/// the caller's next offer included, continues that one session.
#[tokio::test(start_paused = true)]
async fn the_stacks_own_prack_continues_the_session_of_a_confirmed_dialog() {
    let h = Harness::with_transit_delay("b2bua-prack-answer-continues-the-session", 1);
    let alice = h.agent("alice", "127.0.0.1:7590").await;
    let bob = h.agent("bob", "127.0.0.1:7591").await;
    let b2bua = B2buaSut::builder(decision_offering_100rel_toward_bob(7591))
        .start(&h, "b2bua", "127.0.0.1:7592")
        .await;

    let mut call = alice.invite(&bob).with_sdp(ALICE_V1).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    let opening = uas.request().body().to_vec();
    assert_eq!(String::from_utf8_lossy(&opening), ALICE_V1);
    uas.respond(200, "OK").with_sdp(BOB_V1).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut offerless = alice_dialog.request(InDialogMethod::Invite, None).await;
    let mut at_bob = bob.receive("INVITE").await;
    assert!(at_bob.request().body().is_empty(), "an offerless re-INVITE reaches bob");
    at_bob.respond(183, "Session Progress").reliable(4711).with_sdp(BOB_V2).await;
    offerless.expect(183).await;
    let mut prack = bob.receive("PRACK").await;
    let answered = prack.request().body().to_vec();
    assert_eq!(
        sip_message::parse_origin(&answered).expect("the PRACK's o= line").value(),
        origin_at(ALICE_V1.as_bytes(), 2),
        "the PRACK's answer is the next version of the session bob's dialog carries",
    );
    prack.respond(200, "OK").await;

    at_bob.respond(200, "OK").with_sdp(BOB_V2).await;
    let ok = offerless.expect(200).await;
    alice_dialog.ack_for(ok.cseq().seq(), Some(ALICE_V2)).await;
    let acked = bob.receive("ACK").await.request().body().to_vec();

    let mut reoffer = alice_dialog.request(InDialogMethod::Invite, Some(ALICE_V3)).await;
    let mut at_bob = bob.receive("INVITE").await;
    let reoffered = at_bob.request().body().to_vec();
    assert_one_session(&[&opening, &answered, &acked, &reoffered]);
    at_bob.respond(200, "OK").with_sdp(BOB_V2).await;
    reoffer.expect(200).await;
    alice_dialog.ack(None).await;
    bob.receive("ACK").await;

    let mut bye = alice_dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// The caller offers `100rel`, is shown bob's reliable 183 and its offer,
/// PRACKs nothing, and ACKs his early 200 bare: no party answers, so this
/// stack's PRACK answers the offer itself as her ACK arrives and opens the
/// session bob's dialog carries. Her later offer reaches bob as that
/// session's next version.
#[tokio::test(start_paused = true)]
async fn a_later_offer_continues_the_session_a_prack_sent_at_a_bare_ack_opened() {
    let h = Harness::with_transit_delay("b2bua-prack-answer-at-a-bare-ack", 1);
    h.waive(
        WaiverScope::rule(
            "unacked-reliable-provisional",
            "alice never PRACKs the provisional shown to her, so its offer waits for her ACK",
        )
        .on_party("alice"),
    );
    for (party, why) in [
        ("bob", "bob answers 200 before his reliable offer is PRACKed"),
        ("b2bua", "the SUT relays bob's early 200 toward alice, who never PRACKs the 183"),
    ] {
        h.waive(
            WaiverScope::rule("delay-2xx-on-unacked-reliable-1xx-with-sdp", why).on_party(party),
        );
    }
    let alice = h.agent("alice", "127.0.0.1:7600").await;
    let bob = h.agent("bob", "127.0.0.1:7601").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 7601).start(&h, "b2bua", "127.0.0.1:7602").await;

    let mut call =
        alice.invite(&bob).with_header("Supported", "100rel").through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(4711).with_sdp(BOB_V1).await;
    call.expect(183).await;
    uas.respond(200, "OK").with_sdp(BOB_V1).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    let mut prack = bob.receive("PRACK").await;
    let answered = prack.request().body().to_vec();
    assert!(!answered.is_empty(), "the PRACK answers bob's offer");
    prack.respond(200, "OK").await;
    let ack = bob.receive("ACK").await;
    assert!(ack.request().body().is_empty(), "the exchange closed in the PRACK");

    let mut reoffer = alice_dialog.request(InDialogMethod::Invite, Some(ALICE_V1)).await;
    let mut at_bob = bob.receive("INVITE").await;
    assert_one_session(&[&answered, at_bob.request().body()]);
    at_bob.respond(200, "OK").with_sdp(BOB_V1).await;
    reoffer.expect(200).await;
    alice_dialog.ack(None).await;
    bob.receive("ACK").await;

    let mut bye = alice_dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
