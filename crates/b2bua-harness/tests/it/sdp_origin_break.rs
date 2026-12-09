//! A party's own description that breaks the continuity of its `o=` line
//! (RFC 3264 §8): a version below its last, its last version over a changed
//! description, or another username or address under the same sess-id. The
//! far party receives it continuing the session its dialog carries, and every
//! later description of that party on that dialog stays restated. The
//! breaking party alone is charged with the break, on its own dialog: each
//! test waives `sdp-origin-continuity` on that party, never on the B2BUA.

use b2bua_harness::{settle_until, B2buaScene};
use scenario_harness::{Dialog, Harness, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;

/// A description of one audio stream on `port`, under the `o=` value
/// `origin`, its media at the origin's address.
fn described(origin: &str, port: u16) -> String {
    let at = origin.rsplit(' ').next().unwrap_or_default();
    format!(
        "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 {at}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=sendrecv\r\n"
    )
}

/// alice's description at `version` of her session, her stream on `port`.
fn alice(version: u64, port: u16) -> String {
    described(&format!("alice 1 {version} IN IP4 192.0.2.10"), port)
}

/// bob's description at `version` of his session, his stream on `port`.
fn bob(version: u64, port: u16) -> String {
    described(&format!("bob 7 {version} IN IP4 192.0.2.20"), port)
}

/// `authored` as it reaches a dialog whose session `origin` names: the `o=`
/// line replaced, every other line as written.
fn continued(authored: &str, origin: &str) -> String {
    let o_line = authored.split("\r\n").find(|l| l.starts_with("o=")).expect("an o= line");
    authored.replacen(o_line, &format!("o={origin}"), 1)
}

fn body_of(txn: &ServerTxn) -> String {
    String::from_utf8_lossy(txn.request().body()).into_owned()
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

/// alice offers `offer`, bob answers `answer` in the 200, alice ACKs: her
/// dialog and his, each confirmed.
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

/// alice hangs up; the call is reaped with its one record written, and the
/// RFC audit gates the run.
async fn hang_up(s: B2buaScene, mut alice_dialog: Dialog) {
    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one call record");
    s.finish().await;
}

/// The party on `from` sends a re-INVITE offering `offer`; `answerer`, the
/// far party, receives `expected` and answers `answer`, which the offerer
/// receives as `answered`; the offerer ACKs.
async fn reinvite(
    from: &mut Dialog,
    answerer: &scenario_harness::Agent,
    offer: &str,
    expected: &str,
    answer: &str,
    answered: &str,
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

/// The party on `from` sends an UPDATE offering `offer`; `answerer`, the far
/// party, receives `expected` and answers `answer`, which the offerer
/// receives as `answered`.
async fn update(
    from: &mut Dialog,
    answerer: &scenario_harness::Agent,
    offer: &str,
    expected: &str,
    answer: &str,
    answered: &str,
) {
    let mut txn = from.request(InDialogMethod::Update, Some(offer)).await;
    let mut at = answerer.receive("UPDATE").await;
    assert_eq!(body_of(&at), expected, "the UPDATE offer as the far party receives it");
    at.respond(200, "OK").with_sdp(answer).await;
    let ok = txn.expect(200).await;
    assert_eq!(ok.sdp(), Some(answered.as_bytes()), "the answer as the offerer receives it");
}

/// bob previews his answer in an unreliable 183 at version 1, rings with the
/// same description at version 2, and answers with it at version 1 again
/// (RFC 3264 §8: a lower version). alice receives the 200 at the version she
/// holds, the description unchanged; bob's next re-offer, his version 2,
/// reaches her as version 3.
#[tokio::test(start_paused = true)]
async fn a_callee_final_back_at_its_preview_version_keeps_the_version_the_caller_holds() {
    let s = B2buaScene::new("sdp-origin-break-callee-preview").await;
    waive_breaks_of(&s.h, "bob");
    let mut call =
        s.alice.invite(&s.bob).with_sdp(&alice(1, 10000)).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(&bob(1, 20000)).await;
    let preview = call.expect(183).await;
    assert_eq!(preview.sdp(), Some(bob(1, 20000).as_bytes()), "the preview as written");
    uas.respond(180, "Ringing").with_sdp(&bob(2, 20000)).await;
    let ringing = call.expect(180).await;
    assert_eq!(ringing.sdp(), Some(bob(2, 20000).as_bytes()), "the ringing as written");
    uas.respond(200, "OK").with_sdp(&bob(1, 20000)).await;
    let ok = call.expect(200).await;
    assert_eq!(ok.sdp(), Some(bob(2, 20000).as_bytes()), "the final at the version alice holds");
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let reoffer = bob(2, 20002);
    let expected = continued(&reoffer, "bob 7 3 IN IP4 192.0.2.20");
    reinvite(&mut bob_dialog, &s.alice, &reoffer, &expected, &alice(2, 10002), &alice(2, 10002))
        .await;
    hang_up(s, alice_dialog).await;
}

/// bob, at version 5, re-offers a changed description at version 4: alice
/// receives it as version 6 of his session, and his next UPDATE, his version
/// 5, as version 7.
#[tokio::test(start_paused = true)]
async fn a_callee_reoffer_below_its_version_continues_the_callers_session() {
    let s = B2buaScene::new("sdp-origin-break-callee-lower").await;
    waive_breaks_of(&s.h, "bob");
    let (alice_dialog, mut bob_dialog) = establish(&s, &alice(1, 10000), &bob(5, 20000)).await;

    let lower = bob(4, 20002);
    let expected = continued(&lower, "bob 7 6 IN IP4 192.0.2.20");
    reinvite(&mut bob_dialog, &s.alice, &lower, &expected, &alice(2, 10002), &alice(2, 10002))
        .await;
    let next = bob(5, 20004);
    let expected = continued(&next, "bob 7 7 IN IP4 192.0.2.20");
    update(&mut bob_dialog, &s.alice, &next, &expected, &alice(3, 10004), &alice(3, 10004)).await;
    hang_up(s, alice_dialog).await;
}

/// alice re-offers over UPDATE; bob answers with a changed description under
/// the version he already stated: alice receives his answer as his next
/// version.
#[tokio::test(start_paused = true)]
async fn a_callee_answer_changed_under_its_version_reaches_the_caller_one_version_up() {
    let s = B2buaScene::new("sdp-origin-break-callee-same-version").await;
    waive_breaks_of(&s.h, "bob");
    let (mut alice_dialog, _bob_dialog) = establish(&s, &alice(1, 10000), &bob(1, 20000)).await;

    let changed = bob(1, 20002);
    let answered = continued(&changed, "bob 7 2 IN IP4 192.0.2.20");
    update(&mut alice_dialog, &s.bob, &alice(2, 10002), &alice(2, 10002), &changed, &answered)
        .await;
    hang_up(s, alice_dialog).await;
}

/// bob re-offers under his sess-id from another address: alice receives it
/// under the origin she holds, one version up, and his next re-offer from
/// that address one version above that.
#[tokio::test(start_paused = true)]
async fn a_callee_reoffer_from_another_address_keeps_the_origin_the_caller_holds() {
    let s = B2buaScene::new("sdp-origin-break-callee-address").await;
    waive_breaks_of(&s.h, "bob");
    let (alice_dialog, mut bob_dialog) = establish(&s, &alice(1, 10000), &bob(1, 20000)).await;

    for (version, port, restated) in [(2, 20002, 2), (3, 20004, 3)] {
        let moved = described(&format!("bob 7 {version} IN IP4 192.0.2.21"), port);
        let expected = continued(&moved, &format!("bob 7 {restated} IN IP4 192.0.2.20"));
        let answer = alice(version, 10000 + port - 20000);
        reinvite(&mut bob_dialog, &s.alice, &moved, &expected, &answer, &answer).await;
    }
    hang_up(s, alice_dialog).await;
}

/// alice's early UPDATE, after bob's reliable 183 answered her INVITE, offers
/// a changed description under the version her INVITE stated: bob receives it
/// as her version 2.
#[tokio::test(start_paused = true)]
async fn a_caller_early_offer_changed_under_its_version_reaches_the_callee_one_version_up() {
    let s = B2buaScene::new("sdp-origin-break-caller-early-same-version").await;
    waive_breaks_of(&s.h, "alice");
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(&alice(1, 10000))
        .with_header("Supported", "100rel")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(&bob(1, 20000)).await;
    let p183 = call.expect(183).await;
    let mut prack = call.try_prack(&p183).await.expect("the 183 is reliable");
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    let changed = alice(1, 10002);
    let mut early = call.send_request(InDialogMethod::Update).with_sdp(&changed).send().await;
    let mut at_bob = s.bob.receive("UPDATE").await;
    assert_eq!(
        body_of(&at_bob),
        continued(&changed, "alice 1 2 IN IP4 192.0.2.10"),
        "the early re-offer as bob receives it",
    );
    at_bob.respond(200, "OK").with_sdp(&bob(2, 20002)).await;
    let answered = early.expect(200).await;
    assert_eq!(answered.sdp(), Some(bob(2, 20002).as_bytes()), "bob's answer as written");

    uas.respond(200, "OK").await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    hang_up(s, alice_dialog).await;
}

/// alice, at version 4, re-offers the description her INVITE stated at
/// version 2: bob receives it at the version he holds, byte for byte her
/// INVITE's; her next re-offer, her version 3, reaches him as version 5.
#[tokio::test(start_paused = true)]
async fn a_caller_reoffer_back_at_an_older_version_keeps_the_version_the_callee_holds() {
    let s = B2buaScene::new("sdp-origin-break-caller-lower").await;
    waive_breaks_of(&s.h, "alice");
    let (mut alice_dialog, _bob_dialog) = establish(&s, &alice(4, 10000), &bob(1, 20000)).await;

    reinvite(
        &mut alice_dialog,
        &s.bob,
        &alice(2, 10000),
        &alice(4, 10000),
        &bob(2, 20000),
        &bob(2, 20000),
    )
    .await;
    let next = alice(3, 10002);
    let expected = continued(&next, "alice 1 5 IN IP4 192.0.2.10");
    reinvite(&mut alice_dialog, &s.bob, &next, &expected, &bob(3, 20002), &bob(3, 20002)).await;
    hang_up(s, alice_dialog).await;
}

/// alice re-offers over UPDATE under her sess-id with another username: bob
/// receives it under the origin he holds, one version up.
#[tokio::test(start_paused = true)]
async fn a_caller_reoffer_under_another_username_keeps_the_origin_the_callee_holds() {
    let s = B2buaScene::new("sdp-origin-break-caller-username").await;
    waive_breaks_of(&s.h, "alice");
    let (mut alice_dialog, _bob_dialog) = establish(&s, &alice(1, 10000), &bob(1, 20000)).await;

    let renamed = described("alice-2 1 2 IN IP4 192.0.2.10", 10002);
    let expected = continued(&renamed, "alice 1 2 IN IP4 192.0.2.10");
    update(&mut alice_dialog, &s.bob, &renamed, &expected, &bob(2, 20002), &bob(2, 20002)).await;
    hang_up(s, alice_dialog).await;
}
