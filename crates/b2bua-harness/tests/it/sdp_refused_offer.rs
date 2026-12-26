//! An offer refused inside a dialog, by any non-2xx final to its re-INVITE or
//! UPDATE, leaves the session as it was (RFC 3261 §14.1, RFC 3311 §5.2, RFC
//! 3264 §8): no stream it added, removed or changed is part of what either
//! party receives afterwards, unless a provisional had previewed its answer
//! to the offerer.
//!
//! A test whose party breaks a rule on purpose waives that rule on that party
//! alone, never on the B2BUA.

use std::time::Duration;

use b2bua_harness::{settle_until, stated_by_response, B2buaScene};
use scenario_harness::{Agent, Dialog, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;

/// Past the longest wait of RFC 3261 §14.1 before an offer is made again.
const PAST_GLARE: Duration = Duration::from_secs(5);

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

/// alice offers `offer`, bob answers `answer`, each relayed as written; alice
/// ACKs: her dialog and his.
async fn establish(s: &B2buaScene, offer: &str, answer: &str) -> (Dialog, Dialog) {
    let mut call = s.alice.invite(&s.bob).with_sdp(offer).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(answer).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    (alice_dialog, uas.dialog())
}

/// The party on `from` offers `offer` in a `method` request, which reaches
/// `refuser` as written; `refuser` refuses it `status`, and the offerer waits
/// [`PAST_GLARE`].
async fn refused(
    s: &B2buaScene,
    from: &mut Dialog,
    refuser: &Agent,
    (method, status): (InDialogMethod, u16),
    offer: &str,
) {
    let mut txn = from.request(method, Some(offer)).await;
    let mut at = refuser.receive(method.as_str()).await;
    assert_eq!(body_of(&at), offer, "the refused offer as written");
    at.respond(status, "Refused").await;
    txn.expect(status).await;
    s.h.advance(PAST_GLARE).await;
}

/// The party on `from` offers `offer` in a `method` request; `answerer`
/// receives `expected` and answers `answer`, which reaches the offerer as
/// written.
async fn accepted(
    from: &mut Dialog,
    answerer: &Agent,
    method: InDialogMethod,
    (offer, expected): (&str, &str),
    answer: &str,
) {
    let mut txn = from.request(method, Some(offer)).await;
    let mut at = answerer.receive(method.as_str()).await;
    assert_eq!(body_of(&at), expected, "the offer as the far party receives it");
    at.respond(200, "OK").with_sdp(answer).await;
    let ok = txn.expect(200).await;
    assert_eq!(ok.sdp(), Some(answer.as_bytes()), "the answer as written");
    if method == InDialogMethod::Invite {
        from.ack(None).await;
        answerer.receive("ACK").await;
    }
}

async fn hang_up(s: B2buaScene, mut alice_dialog: Dialog) {
    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
}

/// On an audio call, alice's audio+video offer is refused; her next, audio
/// alone, reaches bob as written, and so does bob's to her, each answer with
/// its offer's one m-line.
async fn a_stream_alice_added_is_gone(name: &str, method: InDialogMethod, status: u16) {
    let s = B2buaScene::new(name).await;
    let (mut alice_dialog, mut bob_dialog) =
        establish(&s, &alice(1, &audio(10000)), &bob(1, &audio(20000))).await;
    let larger = alice(2, &(audio(10002) + &video(10004)));
    refused(&s, &mut alice_dialog, &s.bob, (method, status), &larger).await;

    let hers = alice(3, &audio(10006));
    let answer = bob(2, &audio(20002));
    accepted(&mut alice_dialog, &s.bob, method, (&hers, &hers), &answer).await;
    let his = bob(3, &audio(20004));
    let answer = alice(4, &audio(10008));
    accepted(&mut bob_dialog, &s.alice, method, (&his, &his), &answer).await;
    hang_up(s, alice_dialog).await;
}

/// [`a_stream_alice_added_is_gone`], bob the offerer refused.
async fn a_stream_bob_added_is_gone(name: &str, method: InDialogMethod, status: u16) {
    let s = B2buaScene::new(name).await;
    let (mut alice_dialog, mut bob_dialog) =
        establish(&s, &alice(1, &audio(10000)), &bob(1, &audio(20000))).await;
    let larger = bob(2, &(audio(20002) + &video(20004)));
    refused(&s, &mut bob_dialog, &s.alice, (method, status), &larger).await;

    let his = bob(3, &audio(20006));
    let answer = alice(2, &audio(10002));
    accepted(&mut bob_dialog, &s.alice, method, (&his, &his), &answer).await;
    let hers = alice(3, &audio(10004));
    let answer = bob(4, &audio(20008));
    accepted(&mut alice_dialog, &s.bob, method, (&hers, &hers), &answer).await;
    hang_up(s, alice_dialog).await;
}

#[tokio::test(start_paused = true)]
async fn a_stream_of_the_callers_refused_update_is_gone() {
    a_stream_alice_added_is_gone("refused-update-caller-491", InDialogMethod::Update, 491).await;
    a_stream_alice_added_is_gone("refused-update-caller-488", InDialogMethod::Update, 488).await;
    a_stream_alice_added_is_gone("refused-update-caller-504", InDialogMethod::Update, 504).await;
}

#[tokio::test(start_paused = true)]
async fn a_stream_of_the_callees_refused_update_is_gone() {
    a_stream_bob_added_is_gone("refused-update-callee-491", InDialogMethod::Update, 491).await;
    a_stream_bob_added_is_gone("refused-update-callee-488", InDialogMethod::Update, 488).await;
    a_stream_bob_added_is_gone("refused-update-callee-504", InDialogMethod::Update, 504).await;
}

#[tokio::test(start_paused = true)]
async fn a_stream_of_the_callers_refused_reinvite_is_gone() {
    a_stream_alice_added_is_gone("refused-reinvite-caller-491", InDialogMethod::Invite, 491).await;
    a_stream_alice_added_is_gone("refused-reinvite-caller-488", InDialogMethod::Invite, 488).await;
    a_stream_alice_added_is_gone("refused-reinvite-caller-603", InDialogMethod::Invite, 603).await;
}

#[tokio::test(start_paused = true)]
async fn a_stream_of_the_callees_refused_reinvite_is_gone() {
    a_stream_bob_added_is_gone("refused-reinvite-callee-491", InDialogMethod::Invite, 491).await;
    a_stream_bob_added_is_gone("refused-reinvite-callee-488", InDialogMethod::Invite, 488).await;
    a_stream_bob_added_is_gone("refused-reinvite-callee-603", InDialogMethod::Invite, 603).await;
}

/// On an audio+video call, alice's offer putting an image stream in the
/// video's slot (RFC 3264 §8.3) is refused. Her next one drops that slot (§8
/// forbids it): bob receives it with the video he holds at port 0.
#[tokio::test(start_paused = true)]
async fn a_stream_a_refused_offer_changed_is_as_it_was() {
    let s = B2buaScene::new("refused-offer-changed-stream").await;
    s.h.waive(
        WaiverScope::rule(
            "re-offer-m-line-count-monotonic",
            "alice drops a slot on purpose: what bob receives is what this test asserts",
        )
        .on_party("alice"),
    );
    let both = |a: u16, v: u16| audio(a) + &video(v);
    let (mut alice_dialog, _bob_dialog) =
        establish(&s, &alice(1, &both(10000, 10002)), &bob(1, &both(20000, 20002))).await;
    let changed = alice(2, &(audio(10000) + "m=image 10004 udptl t38\r\n"));
    let refusal = (InDialogMethod::Invite, 488);
    refused(&s, &mut alice_dialog, &s.bob, refusal, &changed).await;

    let shorter = alice(3, &audio(10006));
    let mut txn = alice_dialog.request(InDialogMethod::Invite, Some(&shorter)).await;
    let mut at = s.bob.receive("INVITE").await;
    assert_eq!(body_of(&at), alice(3, &both(10006, 0)), "the slot as bob holds it");
    at.respond(200, "OK").with_sdp(&bob(2, &both(20004, 0))).await;
    let ok = txn.expect(200).await;
    assert_eq!(ok.sdp(), Some(bob(2, &audio(20004)).as_bytes()), "her one m-line");
    alice_dialog.ack(None).await;
    s.bob.receive("ACK").await;
    hang_up(s, alice_dialog).await;
}

/// bob answers alice's audio+video re-offer in a reliable 183 she PRACKs,
/// then refuses the re-INVITE 488: the exchange was complete (RFC 3262 §5,
/// RFC 6141 §3.4), so its video stays. alice's next offer drops it (RFC 3264
/// §8 forbids it): bob receives it with the video at port 0.
#[tokio::test(start_paused = true)]
async fn a_stream_answered_before_the_refusal_stays() {
    let s = B2buaScene::new("refused-reinvite-already-answered").await;
    s.h.waive(
        WaiverScope::rule(
            "re-offer-m-line-count-monotonic",
            "alice drops a slot on purpose: what bob receives is what this test asserts",
        )
        .on_party("alice"),
    );
    let (mut alice_dialog, _bob_dialog) =
        establish(&s, &alice(1, &audio(10000)), &bob(1, &audio(20000))).await;
    let mut reinvite = alice_dialog
        .send_request(InDialogMethod::Invite)
        .with_header("Supported", "100rel")
        .with_sdp(&alice(2, &(audio(10002) + &video(10004))))
        .send()
        .await;
    let cseq = reinvite.sent_invite().expect("the re-INVITE alice just sent").cseq().seq();
    let mut at_bob = s.bob.receive("INVITE").await;
    let answer = bob(2, &(audio(20002) + &video(20004)));
    at_bob.respond(183, "Session Progress").reliable(1).with_sdp(&answer).await;
    let rseq = stated_by_response(&reinvite.expect(183).await, "RSeq").expect("a reliable 183");
    let rack = format!("{rseq} {cseq} INVITE");
    let prack = alice_dialog.send_request(InDialogMethod::Prack).with_rack(&rack);
    let mut prack = prack.send().await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    at_bob.respond(488, "Not Acceptable Here").await;
    reinvite.expect(488).await;

    let shorter = alice(3, &audio(10006));
    let mut update = alice_dialog.request(InDialogMethod::Update, Some(&shorter)).await;
    let mut at = s.bob.receive("UPDATE").await;
    assert_eq!(body_of(&at), alice(3, &(audio(10006) + &video(0))), "the slot stays");
    at.respond(200, "OK").with_sdp(&bob(3, &(audio(20006) + &video(0)))).await;
    update.expect(200).await;
    hang_up(s, alice_dialog).await;
}
