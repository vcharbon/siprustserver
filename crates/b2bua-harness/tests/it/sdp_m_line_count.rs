//! The `m=` line count each party sees on its dialog (RFC 3264 §6, §8): an
//! answer carries exactly its offer's m-lines, position by position, and a
//! later description never carries fewer than the session it continues, a
//! stream no longer described kept at its position with port 0. The B2BUA
//! keeps both whatever the far party describes: a description already right
//! relays as written, one that is not is laid out, its `o=` line as written
//! unless the dialog is restated.
//!
//! A test whose party breaks a count on purpose waives that rule on that
//! party alone, never on the B2BUA.

use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    BodyUpdate, CallReleaseResponse, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::ReleaseEventKind;
use scenario_harness::{Dialog, Harness, ServerTxn, WaiverScope};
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
        WaiverScope::rule(rule, format!("{party} breaks it on purpose: what the far party receives is what this test asserts"))
            .on_party(party),
    );
}

/// alice offers `offer`, bob receives it as `expected` and answers `answer`,
/// alice receives `answered` and ACKs: her dialog and his.
async fn establish(
    s: &B2buaScene,
    (offer, expected): (&str, &str),
    (answer, answered): (&str, &str),
) -> (Dialog, Dialog) {
    let mut call = s.alice.invite(&s.bob).with_sdp(offer).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(body_of(&uas), expected, "the initial offer as bob receives it");
    uas.respond(200, "OK").with_sdp(answer).await;
    let ok = call.expect(200).await;
    assert_eq!(ok.sdp(), Some(answered.as_bytes()), "the answer as alice receives it");
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    (alice_dialog, uas.dialog())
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
    assert_eq!(ok.sdp(), Some(answered.as_bytes()), "the answer as the offerer receives it");
    from.ack(None).await;
    answerer.receive("ACK").await;
}

async fn hang_up(s: B2buaScene, mut alice_dialog: Dialog) {
    s.hangup(&mut alice_dialog).await;
    settle_until(|| !s.b2bua.cdr_records().is_empty()).await;
    s.finish().await;
}

/// alice re-offers audio only, dropping her video m-line (RFC 3264 §8 keeps
/// it at port 0): bob receives it with the video m-line rejected, her `o=`
/// as written, and answers both; alice receives his answer with her one
/// m-line, his `o=` as written. bob's next offer reaches alice with every
/// m-line he wrote, the one she no longer describes included (RFC 3264 §8),
/// and her answer to it reaches him as written.
#[tokio::test(start_paused = true)]
async fn a_reoffer_dropping_an_m_line_reaches_the_far_party_with_it_rejected() {
    let s = B2buaScene::new("sdp-m-line-count-dropped-on-relay").await;
    waive_on(&s, "re-offer-m-line-count-monotonic", "alice");
    let (a1, b1) =
        (alice(1, &(audio(10000) + &video(10002))), bob(1, &(audio(20000) + &video(20002))));
    let (mut alice_dialog, mut bob_dialog) = establish(&s, (&a1, &a1), (&b1, &b1)).await;

    let shrunk = alice(2, &audio(10004));
    let padded = alice(2, &(audio(10004) + &video(0)));
    let answer = bob(2, &(audio(20004) + &video(0)));
    reinvite(&mut alice_dialog, &s.bob, (&shrunk, &padded), (&answer, &bob(2, &audio(20004))))
        .await;

    let again = bob(3, &(audio(20006) + &video(0) + "a=inactive\r\n"));
    let hers = alice(3, &(audio(10006) + &video(0) + "a=inactive\r\n"));
    reinvite(&mut bob_dialog, &s.alice, (&again, &again), (&hers, &hers)).await;
    hang_up(s, alice_dialog).await;
}

/// bob rejects alice's video. Her offerless re-INVITE draws his 2xx offer
/// without his rejected video m-line (RFC 3264 §8 forbids it): alice receives
/// it with that m-line at port 0, and her ACK answer reaches bob with his
/// offer's one m-line. alice's next re-offer keeps the rejected slot: bob
/// receives every m-line she wrote, and his answer reaches her as written.
#[tokio::test(start_paused = true)]
async fn a_reoffer_keeping_a_slot_the_far_party_dropped_reaches_it_with_the_slot() {
    let s = B2buaScene::new("sdp-m-line-count-slot-the-far-party-dropped").await;
    waive_on(&s, "re-offer-m-line-count-monotonic", "bob");
    let a1 = alice(1, &(audio(10000) + &video(10002)));
    let b1 = bob(1, &(audio(20000) + &video(0)));
    let (mut alice_dialog, _bob_dialog) = establish(&s, (&a1, &a1), (&b1, &b1)).await;

    let mut offerless = alice_dialog.request(InDialogMethod::Invite, None).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    let dropped = bob(2, &audio(20002));
    at_bob.respond(200, "OK").with_sdp(&dropped).await;
    let ok = offerless.expect(200).await;
    let padded = bob(2, &(audio(20002) + &video(0)));
    assert_eq!(ok.sdp(), Some(padded.as_bytes()), "bob's offer keeps alice's two m-lines");
    alice_dialog.ack(Some(&alice(2, &(audio(10004) + &video(0))))).await;
    let ack = s.bob.receive("ACK").await;
    assert_eq!(body_of(&ack), alice(2, &audio(10004)), "alice's answer on bob's one m-line");

    let kept = alice(3, &(audio(10006) + &video(0) + "a=inactive\r\n"));
    let answer = bob(3, &(audio(20004) + &video(0) + "a=inactive\r\n"));
    reinvite(&mut alice_dialog, &s.bob, (&kept, &kept), (&answer, &answer)).await;
    hang_up(s, alice_dialog).await;
}

/// bob answers alice's one-stream re-offer with a second m-line of his own
/// (RFC 3264 §6 forbids it): alice receives his answer with her one m-line.
#[tokio::test(start_paused = true)]
async fn an_answer_with_more_m_lines_than_its_offer_reaches_the_offerer_trimmed() {
    let s = B2buaScene::new("sdp-m-line-count-answer-more").await;
    waive_on(&s, "answer-m-line-count-matches-offer", "bob");
    let (a1, b1) = (alice(1, &audio(10000)), bob(1, &audio(20000)));
    let (mut alice_dialog, _bob_dialog) = establish(&s, (&a1, &a1), (&b1, &b1)).await;

    let offer = alice(2, &audio(10002));
    let more = bob(2, &(audio(20002) + &video(20004)));
    reinvite(&mut alice_dialog, &s.bob, (&offer, &offer), (&more, &bob(2, &audio(20002)))).await;
    hang_up(s, alice_dialog).await;
}

/// bob answers alice's audio+video offer with his audio alone (RFC 3264 §6
/// forbids it): alice receives his answer with her video m-line rejected.
#[tokio::test(start_paused = true)]
async fn an_answer_with_fewer_m_lines_than_its_offer_reaches_the_offerer_with_them_rejected() {
    let s = B2buaScene::new("sdp-m-line-count-answer-fewer").await;
    waive_on(&s, "answer-m-line-count-matches-offer", "bob");
    let a1 = alice(1, &(audio(10000) + &video(10002)));
    let fewer = bob(1, &audio(20000));
    let rejected = bob(1, &(audio(20000) + &video(0)));
    let (alice_dialog, _bob_dialog) = establish(&s, (&a1, &a1), (&fewer, &rejected)).await;
    hang_up(s, alice_dialog).await;
}

/// The routing decision replaces alice's audio+video offer with an audio-only
/// one: bob's answer to it reaches alice with her video m-line rejected, his
/// audio in her audio slot.
#[tokio::test(start_paused = true)]
async fn an_answer_to_a_replaced_offer_reaches_the_caller_on_her_offer() {
    let replacement = described("anchor 505 1 IN IP4 192.0.2.50", &audio(40000));
    let replaced = replacement.clone();
    let s = B2buaScene::with_b2bua("sdp-m-line-count-replaced-offer", move |bob_port| {
        let decision = std::sync::Arc::new(
            ScriptedDecisionEngine::builder()
                .fallback(move |_req| {
                    let mut r = route_to("127.0.0.1", bob_port);
                    r.update_body = BodyUpdate::Replace(replaced.clone());
                    NewCallResponse::Route(r)
                })
                .build(),
        );
        B2buaSut::builder(decision)
    })
    .await;
    let a1 = alice(1, &(audio(10000) + &video(10002)));
    let b1 = bob(1, &audio(20000));
    let answered = bob(1, &(audio(20000) + &video(0)));
    let (alice_dialog, _bob_dialog) = establish(&s, (&a1, &replacement), (&b1, &answered)).await;
    hang_up(s, alice_dialog).await;
}

/// alice offers best-effort SRTP, her audio as `RTP/SAVP` then as `RTP/AVP`;
/// the routing decision replaces her offer with a plain audio one. bob's
/// plain audio answer reaches alice in her `RTP/AVP` m-line, the transport it
/// answers (RFC 3264 §6), her `RTP/SAVP` m-line rejected.
#[tokio::test(start_paused = true)]
async fn an_answer_to_a_replaced_offer_takes_the_callers_m_line_of_its_transport() {
    let replacement = described("anchor 505 1 IN IP4 192.0.2.50", &audio(40000));
    let replaced = replacement.clone();
    let s = B2buaScene::with_b2bua("sdp-m-line-count-replaced-offer-transport", move |bob_port| {
        let decision = std::sync::Arc::new(
            ScriptedDecisionEngine::builder()
                .fallback(move |_req| {
                    let mut r = route_to("127.0.0.1", bob_port);
                    r.update_body = BodyUpdate::Replace(replaced.clone());
                    NewCallResponse::Route(r)
                })
                .build(),
        );
        B2buaSut::builder(decision)
    })
    .await;
    let secure = "m=audio 10000 RTP/SAVP 0\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:QUxJQ0VZQUxJQ0VZQUxJQ0VZQUxJQ0VZQUxJQ0VZ\r\n";
    let a1 = alice(1, &(secure.to_string() + &audio(10002)));
    let b1 = bob(1, &audio(20000));
    let answered = bob(1, &("m=audio 0 RTP/SAVP 0\r\n".to_string() + &audio(20000)));
    let (alice_dialog, _bob_dialog) = establish(&s, (&a1, &replacement), (&b1, &answered)).await;
    hang_up(s, alice_dialog).await;
}

/// bob re-offers a changed description under the version he already stated:
/// alice receives it restated in place. alice then re-offers audio only,
/// dropping her video m-line (RFC 3264 §8 forbids it): bob receives both
/// m-lines, video at port 0, and alice's answer carries her one m-line.
#[tokio::test(start_paused = true)]
async fn a_dropped_m_line_after_an_in_place_mend_keeps_each_dialogs_count() {
    let s = B2buaScene::new("sdp-m-line-count-dropped-after-mend").await;
    waive_on(&s, "sdp-origin-continuity", "bob");
    waive_on(&s, "re-offer-m-line-count-monotonic", "alice");
    let (a1, b1) =
        (alice(1, &(audio(10000) + &video(10002))), bob(1, &(audio(20000) + &video(20002))));
    let (mut alice_dialog, mut bob_dialog) = establish(&s, (&a1, &a1), (&b1, &b1)).await;

    let broken = bob(1, &(audio(20004) + &video(20006)));
    let mended = bob(2, &(audio(20004) + &video(20006)));
    let a2 = alice(2, &(audio(10004) + &video(10006)));
    reinvite(&mut bob_dialog, &s.alice, (&broken, &mended), (&a2, &a2)).await;

    let shrunk = alice(3, &audio(10008));
    let padded = alice(3, &(audio(10008) + &video(0)));
    let answer = bob(2, &(audio(20008) + &video(0)));
    reinvite(&mut alice_dialog, &s.bob, (&shrunk, &padded), (&answer, &bob(3, &audio(20008))))
        .await;
    hang_up(s, alice_dialog).await;
}

const ALICE_AV_OFFER: &str = "v=0\r\no=alice 101 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\nm=video 10002 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
const BOB_AV_ANSWER: &str = "v=0\r\no=bob 202 1 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\nm=video 20002 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
const AUDIO_ONLY_OFFER: &str = "v=0\r\no=anchor 505 1 IN IP4 127.0.0.5\r\ns=-\r\nc=IN IP4 127.0.0.5\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n";
const MEDIA_ANSWER: &str = "v=0\r\no=media 404 1 IN IP4 127.0.0.4\r\ns=-\r\nc=IN IP4 127.0.0.4\r\nt=0 0\r\nm=audio 50000 RTP/AVP 0\r\n";
const ALICE_AV_REANSWER: &str = "v=0\r\no=alice 101 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\n";
/// alice keeps the rejected video slot and appends a new video stream below
/// it (RFC 3264 §8.1).
const ALICE_APPENDS_VIDEO: &str = "v=0\r\no=alice 101 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\nm=video 10006 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
/// The destination receives alice's three m-lines, her rejected slot
/// included, in its own session; it declines the video.
const AT_MEDIA: &str = "v=0\r\no=anchor 505 2 IN IP4 127.0.0.5\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\nm=video 10006 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
const MEDIA_DECLINES_VIDEO: &str = "v=0\r\no=media 404 2 IN IP4 127.0.0.4\r\ns=-\r\nc=IN IP4 127.0.0.4\r\nt=0 0\r\nm=audio 50002 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\nm=video 0 RTP/AVP 96\r\n";
/// What alice receives of that answer: her three m-lines, the destination's
/// video in her appended slot, her rejected slot kept rejected.
const AT_ALICE: &str = "v=0\r\no=bob 202 3 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.4\r\nt=0 0\r\nm=audio 50002 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\nm=video 0 RTP/AVP 96\r\n";

/// The re-offer of a reroute scenario: what alice offers, what the
/// destination receives and answers, what alice receives.
struct ReOffer {
    offer: &'static str,
    at_media: &'static str,
    answer: &'static str,
    at_alice: &'static str,
}

/// Where a reroute takes the call: the offer the routing decision gives the
/// destination, the destination's answer to it, and alice's answer to the
/// stack's re-offer laying that answer on her two m-lines.
struct Destination {
    offer: &'static str,
    answer: &'static str,
    alice_answers: &'static str,
}

/// An audio-only destination: alice holds audio and a rejected video slot.
const AUDIO_DESTINATION: Destination =
    Destination { offer: AUDIO_ONLY_OFFER, answer: MEDIA_ANSWER, alice_answers: ALICE_AV_REANSWER };

/// An audio+video call is rerouted to `to`. alice then makes `re`'s
/// re-offer, which the destination answers; every party is compliant. `base`
/// is the first of the four consecutive ports the parties take.
async fn re_offer_after_a_reroute(name: &str, base: u16, to: Destination, re: ReOffer) {
    let at = |n: u16| format!("127.0.0.1:{}", base + n);
    let h = Harness::new(name);
    let alice = h.agent("alice", &at(0)).await;
    let bob = h.agent("bob", &at(1)).await;
    let media = h.agent("media", &at(2)).await;

    let (bob_port, media_port, replacement) = (base + 1, base + 2, to.offer);
    let decision = std::sync::Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| {
                let mut r = route_to("127.0.0.1", bob_port);
                r.features.platform.max_duration_ms = 60_000;
                r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
                r.callback_context = Some("ctx-release".into());
                NewCallResponse::Route(r)
            })
            .on_release(move |_req| {
                let mut r = route_to("127.0.0.1", media_port);
                r.update_body = BodyUpdate::Replace(replacement.to_string());
                ReleaseOutcome::Respond(CallReleaseResponse::Route(r))
            })
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
        })
        .start(&h, "b2bua", &at(3))
        .await;

    let mut call = alice.invite(&bob).with_sdp(ALICE_AV_OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(BOB_AV_ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(Duration::from_secs(61)).await;
    let mut media_uas = media.receive("INVITE").await;
    media_uas.respond(200, "OK").with_sdp(to.answer).await;
    let tag = media_uas.dialog().local_tag().to_string();
    while let Some(mut again) = media.try_receive_tolerating("INVITE", &[]).await {
        again.respond(200, "OK").with_sdp(to.answer).with_to_tag(&tag).await;
    }
    media.receive("ACK").await;
    let mut a_realign = alice.receive("INVITE").await;
    a_realign.respond(200, "OK").with_sdp(to.alice_answers).await;
    alice.receive("ACK").await;
    bob.receive("BYE").await.respond(200, "OK").await;

    let mut reinvite = alice_dialog.request(InDialogMethod::Invite, Some(re.offer)).await;
    let mut at_media = media.receive("INVITE").await;
    assert_eq!(body_of(&at_media), re.at_media, "alice's streams, in the destination's session");
    at_media.respond(200, "OK").with_sdp(re.answer).await;
    let ok = reinvite.expect(200).await;
    assert_eq!(
        String::from_utf8_lossy(ok.body()),
        re.at_alice,
        "the answer carries alice's m-lines, each stream at the position of the one it answers",
    );
    alice_dialog.ack(None).await;
    media.receive("ACK").await;

    let mut alice_bye = alice_dialog.bye().await;
    media.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    let _ = h.finish().await;
}

/// After the reroute alice keeps her rejected video slot and appends a new
/// video stream (RFC 3264 §8.1): the destination receives her three m-lines
/// and declines the video. Her answer carries her three m-lines.
#[tokio::test(start_paused = true)]
async fn an_answer_to_an_offer_appending_a_stream_after_a_reroute_keeps_the_offers_m_lines() {
    let re = ReOffer {
        offer: ALICE_APPENDS_VIDEO,
        at_media: AT_MEDIA,
        answer: MEDIA_DECLINES_VIDEO,
        at_alice: AT_ALICE,
    };
    re_offer_after_a_reroute("sdp-m-line-count-append-after-reroute", 5933, AUDIO_DESTINATION, re)
        .await;
}

/// After the reroute alice appends two video streams; the destination
/// receives her four m-lines, declines the first new video and accepts the
/// second. alice receives each answer at the position of the stream it
/// answers: her first new video rejected, her second accepted, never by media
/// type in her first free video slot.
#[tokio::test(start_paused = true)]
async fn an_answer_reaches_the_offerer_stream_by_stream_where_the_streams_share_a_media_type() {
    let re = ReOffer {
        offer: "v=0\r\no=alice 101 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\nm=video 10006 RTP/AVP 96\r\nm=video 10008 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
        at_media: "v=0\r\no=anchor 505 2 IN IP4 127.0.0.5\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\nm=video 10006 RTP/AVP 96\r\nm=video 10008 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
        answer: "v=0\r\no=media 404 2 IN IP4 127.0.0.4\r\ns=-\r\nc=IN IP4 127.0.0.4\r\nt=0 0\r\nm=audio 50002 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\nm=video 0 RTP/AVP 96\r\nm=video 50008 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
        at_alice: "v=0\r\no=bob 202 3 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.4\r\nt=0 0\r\nm=audio 50002 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\nm=video 0 RTP/AVP 96\r\nm=video 50008 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
    };
    let name = "sdp-m-line-count-two-appended-after-reroute";
    re_offer_after_a_reroute(name, 5973, AUDIO_DESTINATION, re).await;
}

/// A video-only destination: its video takes alice's video slot, her audio
/// slot rejected, so its streams and hers stand in other orders.
const VIDEO_DESTINATION: Destination = Destination {
    offer: "v=0\r\no=anchor 505 1 IN IP4 127.0.0.5\r\ns=-\r\nc=IN IP4 127.0.0.5\r\nt=0 0\r\nm=video 40000 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
    answer: "v=0\r\no=media 404 1 IN IP4 127.0.0.4\r\ns=-\r\nc=IN IP4 127.0.0.4\r\nt=0 0\r\nm=video 50000 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
    alice_answers: "v=0\r\no=alice 101 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=video 10002 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
};

/// After a reroute to a video-only destination, alice re-offers her audio
/// slot still rejected, her video, and a new video stream (RFC 3264 §8.1).
/// The destination receives its own video first, then alice's rejected audio
/// and her new video in her order: every m-line she wrote, the one it never
/// described included. It accepts both videos; alice receives each answer at
/// the position of the stream it answers.
#[tokio::test(start_paused = true)]
async fn a_reoffer_reaches_a_destination_in_its_order_with_the_slots_it_never_described() {
    let re = ReOffer {
        offer: "v=0\r\no=alice 101 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=video 10006 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\nm=video 10008 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
        at_media: "v=0\r\no=anchor 505 2 IN IP4 127.0.0.5\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=video 10006 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\nm=audio 0 RTP/AVP 0\r\nm=video 10008 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
        answer: "v=0\r\no=media 404 2 IN IP4 127.0.0.4\r\ns=-\r\nc=IN IP4 127.0.0.4\r\nt=0 0\r\nm=video 50002 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\nm=audio 0 RTP/AVP 0\r\na=inactive\r\nm=video 50004 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
        at_alice: "v=0\r\no=bob 202 3 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.4\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\na=inactive\r\nm=video 50002 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\nm=video 50004 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n",
    };
    let name = "sdp-m-line-count-never-described-after-reroute";
    re_offer_after_a_reroute(name, 5953, VIDEO_DESTINATION, re).await;
}

/// A service answering the caller's re-INVITE itself, with an audio-only
/// description.
mod answers_here {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
        ServiceSeed, SERVICE_LAYER,
    };
    use call::Direction;

    pub const AUDIO_ONLY: &str = "v=0\r\no=here 9 1 IN IP4 192.0.2.90\r\ns=-\r\nc=IN IP4 192.0.2.90\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";

    fn in_dialog(ctx: &RuleContext) -> bool {
        ctx.request().is_some_and(|r| r.to().tag().is_some())
    }

    fn answer(_ctx: &RuleContext) -> Option<RuleHandleResult> {
        Some(RuleHandleResult::new(vec![RuleAction::Respond {
            status: 200,
            reason: "OK".into(),
            body: AUDIO_ONLY.as_bytes().to_vec(),
            content_type: Some("application/sdp".into()),
        }]))
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![RuleDefinition {
            id: "answers-reinvite-here",
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher: Match::request()
                .method("INVITE")
                .direction(Direction::FromA)
                .filter(in_dialog),
            handle: answer,
            machine: None,
            active_states: &[],
            transitions: &[],
            effects: &[],
            teardown: false,
        }]
    }

    fn init(_call: &RuleCall) -> Option<ServiceSeed> {
        None
    }

    pub fn service_def() -> ServiceDef {
        ServiceDef { id: "answers-here", init, rules }
    }
}

/// alice re-offers audio and video; a service answers it itself with an
/// audio-only description: alice receives that answer with her video m-line
/// rejected.
#[tokio::test(start_paused = true)]
async fn an_answer_the_stack_gives_itself_carries_its_offers_m_lines() {
    let s = B2buaScene::with_b2bua("sdp-m-line-count-own-answer", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).services(vec![answers_here::service_def()])
    })
    .await;
    let (a1, b1) = (alice(1, &audio(10000)), bob(1, &audio(20000)));
    let (mut alice_dialog, _bob_dialog) = establish(&s, (&a1, &a1), (&b1, &b1)).await;

    let offer = alice(2, &(audio(10002) + &video(10004)));
    let mut txn = alice_dialog.request(InDialogMethod::Invite, Some(&offer)).await;
    let ok = txn.expect(200).await;
    let m_lines: Vec<String> = String::from_utf8_lossy(ok.body())
        .lines()
        .filter(|l| l.starts_with("m="))
        .map(str::to_string)
        .collect();
    assert_eq!(m_lines, ["m=audio 30000 RTP/AVP 0", "m=video 0 RTP/AVP 96"], "alice's two m-lines");
    alice_dialog.ack(None).await;
    hang_up(s, alice_dialog).await;
}
