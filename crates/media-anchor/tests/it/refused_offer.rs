//! An offer refused inside an anchored call (RFC 3264 §8): the descriptions
//! that cross afterwards hold no stream of it, and an answer holds exactly
//! its offer's m-lines (§6), read as the offerer wrote them, not as the relay
//! restates them.

use std::time::Duration;

use scenario_harness::{Agent, Dialog, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::types::SipResponse;

use crate::scene::{Anchored, HOP, SIDE_A, SIDE_B};

/// Past the longest wait of RFC 3261 §14.1 before an offer is made again.
const PAST_GLARE: Duration = Duration::from_secs(5);

/// A video m-line of either party, at `port`.
fn video(port: u16) -> String {
    format!("m=video {port} RTP/AVP 31\r\n")
}

/// Alice's description, the `version`th of her session: audio, then `more`.
fn alice(version: u64, more: &str) -> String {
    format!(
        "v=0\r\no=alice 2890844526 {version} IN IP4 192.0.2.10\r\ns=-\r\n\
         c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n{more}"
    )
}

/// Bob's description, the `version`th of his session: audio, then `more`.
fn bob(version: u64, more: &str) -> String {
    format!(
        "v=0\r\no=bob 2808844564 {version} IN IP4 198.51.100.20\r\ns=-\r\n\
         c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n{more}"
    )
}

/// The `m=` lines of `sdp`, in order.
fn m_lines(sdp: &[u8]) -> Vec<String> {
    let sdp = String::from_utf8_lossy(sdp);
    sdp.lines().filter(|line| line.starts_with("m=")).map(str::to_string).collect()
}

/// The audio m-line received at the relay's `port`, alone.
fn audio_at(port: u16) -> Vec<String> {
    vec![format!("m=audio {port} RTP/AVP 0")]
}

fn offered(txn: &ServerTxn) -> Vec<String> {
    m_lines(txn.request().body())
}

fn answered(ok: &SipResponse) -> Vec<String> {
    m_lines(ok.body())
}

/// alice's audio+video UPDATE, inside the early dialog bob's PRACKed 183
/// answered her in, crosses bob's own UPDATE: each draws 491. bob's UPDATE
/// again, audio alone, reaches her with one m-line, and so does her answer
/// reach him.
#[tokio::test(start_paused = true)]
async fn an_early_update_after_a_refused_one_is_answered_with_its_own_m_lines() {
    let anchored = Anchored::new("anchored-refused-early-update", 8).await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(&alice(1, ""));
    let invite = invite.with_header("Supported", "100rel").through(scene.b2bua.addr);
    let mut call = invite.send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(&bob(1, "")).await;
    let shown = call.expect(183).await;
    let (mut prack, _) = call.try_prack_carrying(&shown, None).await.unwrap();
    scene.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    let ringing = shown.to().tag().unwrap();
    let larger = alice(2, &video(49172));
    let update = call.send_request(InDialogMethod::Update).with_to_tag(ringing);
    let mut hers = update.with_sdp(&larger).send().await;
    let mut at_bob = scene.bob.receive("UPDATE").await;
    assert_eq!(offered(&at_bob).len(), 2, "the audio and the video are offered");
    let mut bob_dialog = uas.dialog();
    let mut his = bob_dialog.request(InDialogMethod::Update, Some(&bob(2, ""))).await;
    his.expect(491).await;
    at_bob.respond(491, "Request Pending").await;
    hers.expect(491).await;
    scene.h.advance(PAST_GLARE).await;

    let mut his = bob_dialog.request(InDialogMethod::Update, Some(&bob(3, ""))).await;
    let mut at_alice = scene.alice.receive("UPDATE").await;
    assert_eq!(offered(&at_alice), audio_at(SIDE_A), "bob's one stream");
    at_alice.respond(200, "OK").with_sdp(&alice(3, "")).await;
    assert_eq!(answered(&his.expect(200).await), audio_at(SIDE_B), "alice's one stream");

    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// The audio+video re-INVITE of the party on `from` is refused 488 by
/// `refuser`; the refuser's own, on `back`, audio alone, is offered and
/// answered with one m-line on each side of the relay.
async fn a_refused_reinvite_leaves_one_stream(
    anchored: &Anchored,
    (from, offerer, offerers_port): (&mut Dialog, &Agent, u16),
    (back, refuser, refusers_port): (&mut Dialog, &Agent, u16),
    (larger, offer, answer): (&str, &str, &str),
) {
    let mut refused = from.request(InDialogMethod::Invite, Some(larger)).await;
    let mut at = refuser.receive("INVITE").await;
    assert_eq!(offered(&at).len(), 2, "the audio and the video are offered");
    at.respond(488, "Not Acceptable Here").await;
    refused.expect(488).await;
    anchored.scene.h.advance(HOP).await;

    let mut next = back.request(InDialogMethod::Invite, Some(offer)).await;
    let mut at = offerer.receive("INVITE").await;
    assert_eq!(offered(&at), audio_at(offerers_port), "the offer's one stream");
    at.respond(200, "OK").with_sdp(answer).await;
    assert_eq!(answered(&next.expect(200).await), audio_at(refusers_port), "the answer's one");
    back.ack(None).await;
    offerer.receive("ACK").await;
}

/// alice offers audio and bob answers it: her dialog and his.
async fn established(anchored: &Anchored) -> (Dialog, Dialog) {
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(&alice(1, ""));
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&bob(1, "")).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    (dialog, uas.dialog())
}

#[tokio::test(start_paused = true)]
async fn an_offer_after_the_callers_refused_reinvite_is_answered_with_its_own_m_lines() {
    let anchored = Anchored::new("anchored-refused-reinvite-caller", 8).await;
    let (mut hers, mut his) = established(&anchored).await;
    let scene = &anchored.scene;
    a_refused_reinvite_leaves_one_stream(
        &anchored,
        (&mut hers, &scene.alice, SIDE_A),
        (&mut his, &scene.bob, SIDE_B),
        (&alice(2, &video(49172)), &bob(2, ""), &alice(3, "")),
    )
    .await;
    scene.hangup(&mut hers).await;
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_offer_after_the_callees_refused_reinvite_is_answered_with_its_own_m_lines() {
    let anchored = Anchored::new("anchored-refused-reinvite-callee", 8).await;
    let (mut hers, mut his) = established(&anchored).await;
    let scene = &anchored.scene;
    a_refused_reinvite_leaves_one_stream(
        &anchored,
        (&mut his, &scene.bob, SIDE_B),
        (&mut hers, &scene.alice, SIDE_A),
        (&bob(2, &video(5006)), &alice(2, ""), &bob(3, "")),
    )
    .await;
    scene.hangup(&mut hers).await;
    anchored.finish().await;
}

/// bob answers alice's audio+video re-offer with his audio alone, against
/// RFC 3264 §6: she receives her video m-line rejected.
#[tokio::test(start_paused = true)]
async fn an_answer_short_of_a_stream_reaches_the_offerer_with_it_rejected() {
    let anchored = Anchored::new("anchored-short-answer", 8).await;
    let (mut hers, _his) = established(&anchored).await;
    let scene = &anchored.scene;
    let rule = "answer-m-line-count-matches-offer";
    let on_purpose = "bob leaves a stream unanswered on purpose: what alice receives is asserted";
    scene.h.waive(WaiverScope::rule(rule, on_purpose).on_party("bob"));
    let mut reinvite = hers.request(InDialogMethod::Invite, Some(&alice(2, &video(49172)))).await;
    let mut at = scene.bob.receive("INVITE").await;
    at.respond(200, "OK").with_sdp(&bob(2, "")).await;
    let expected = [audio_at(SIDE_A), vec!["m=video 0 RTP/AVP 31".to_string()]].concat();
    assert_eq!(answered(&reinvite.expect(200).await), expected);
    hers.ack(None).await;
    scene.bob.receive("ACK").await;
    let bob_at = scene.bob.addr();
    scene.hangup(&mut hers).await;
    anchored.finish_with_peer_finding(&[(rule, bob_at)]).await;
}
