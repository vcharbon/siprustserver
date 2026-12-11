//! An offer whose description the B2BUA cannot read (RFC 4566 §5.2 makes the
//! `o=` line mandatory) leaves as written, and the answer to it reaches the
//! offerer with every m-line its answerer wrote: no stream order or slot the
//! B2BUA kept from an earlier description of the offerer's applies to it
//! (RFC 3264 §6).
//!
//! The offerer breaks the SDP grammar on purpose: that rule is waived on it,
//! and on the B2BUA for the description it relays as written.

use b2bua_harness::{settle_until, B2buaScene};
use scenario_harness::{Dialog, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;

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

/// `party` breaks `rule` on purpose: the finding on it must be raised, and it
/// is the only one waived.
fn waive_on(s: &B2buaScene, rule: &str, party: &str) {
    s.h.waive(
        WaiverScope::rule(
            rule,
            format!("{party} breaks it on purpose: what the far party receives is what this test asserts"),
        )
        .on_party(party),
    );
}

/// The party on `from` re-offers `offer`; `answerer` receives `expected` and
/// answers `answer`, which the offerer receives as `answered`; the offerer
/// ACKs.
async fn reinvite(
    from: &mut Dialog,
    answerer: &scenario_harness::Agent,
    (offer, expected): (&str, &str),
    (answer, answered): (&str, &str),
) {
    let mut txn = from.request(InDialogMethod::Invite, Some(offer)).await;
    let mut at = answerer.receive("INVITE").await;
    assert_eq!(body_of(&at), expected, "the re-offer as the far party receives it");
    at.respond(200, "OK").with_sdp(answer).await;
    let ok = txn.expect(200).await;
    assert_eq!(
        String::from_utf8_lossy(ok.body()),
        answered,
        "the answer as the offerer receives it"
    );
    from.ack(None).await;
    answerer.receive("ACK").await;
}

/// alice's audio-only re-offer reaches bob with her dropped video m-line at
/// port 0 (RFC 3264 §8), and his answer reaches her with her one m-line.
/// alice then re-offers audio and a rejected video with no `o=` line: bob
/// receives it as written, and his answer to both reaches alice with both,
/// the video at port 0 included.
#[tokio::test(start_paused = true)]
async fn an_answer_to_an_unread_offer_keeps_every_m_line_its_answerer_wrote() {
    let s = B2buaScene::new("sdp-unread-offer-answer-m-lines").await;
    waive_on(&s, "re-offer-m-line-count-monotonic", "alice");
    waive_on(&s, "sdp-body-parseable", "alice");
    s.h.waive(
        WaiverScope::rule(
            "sdp-body-parseable",
            "the SUT relays alice's unreadable offer as written: a back-to-back UA does not \
             rewrite a description it cannot read",
        )
        .on_party("b2bua"),
    );
    let (a1, b1) =
        (alice(1, &(audio(10000) + &video(10002))), bob(1, &(audio(20000) + &video(20002))));
    let mut call = s.alice.invite(&s.bob).with_sdp(&a1).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&b1).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let shrunk = alice(2, &audio(10004));
    let padded = alice(2, &(audio(10004) + &video(0)));
    let answer = bob(2, &(audio(20004) + &video(0)));
    reinvite(&mut alice_dialog, &s.bob, (&shrunk, &padded), (&answer, &bob(2, &audio(20004))))
        .await;

    let originless =
        format!("v=0\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n{}", audio(10006) + &video(0));
    let both = bob(3, &(audio(20006) + &video(0)));
    reinvite(&mut alice_dialog, &s.bob, (&originless, &originless), (&both, &both)).await;

    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
}
