//! A session description framed in a `multipart/…` body (RFC 5621 §3.1) on
//! an anchored call: whatever message carries it, it leaves on the relay as a
//! bare one does, and every octet around it, the other parts and every part's
//! head included, leaves as it came. The description moved is the one a UA
//! reads (`sip_message::description_at`); a description whose disposition is
//! not a session's rides untouched.

use std::sync::Arc;

use b2bua::anchor::{AnchorCommand, AnchorSideId, Direction};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{BodyUpdate, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::B2buaSut;
use media_harness::ClipName;
use media_relay_core::Side;
use sip_message::generators::InDialogMethod;
use sip_message::header::{HeaderName, MediaType, ParamValue};
use sip_message::{decompose_multipart, MultipartPart, SipRequest, SipResponse};

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER, SIDE_A, SIDE_B};

/// A body framed by hand: its `Content-Type`, and the octets before and
/// after its session description.
struct Framing {
    content_type: &'static str,
    before: &'static [u8],
    after: &'static [u8],
}

/// The description alone.
const ALONE: Framing = Framing {
    content_type: "multipart/mixed;boundary=fr",
    before: b"--fr\r\nContent-Type: application/sdp\r\n\r\n",
    after: b"\r\n--fr--\r\n",
};

/// The description after a text part, a preamble before both, its part's
/// head written unlike the stack would.
const AFTER_TEXT: Framing = Framing {
    content_type: "multipart/mixed;boundary=\"fr\"",
    before: b"a preamble\r\n--fr\r\nContent-Type: text/plain\r\n\r\nc=IN IP4 192.0.2.10\r\n\
              --fr\r\ncontent-TYPE:   application/sdp\r\n\
              CONTENT-disposition:\tsession;\r\n\thandling=required\r\n\r\n",
    after: b"\r\n--fr--\r\n",
};

/// The description before a binary part whose octets are no UTF-8.
const BEFORE_BINARY: Framing = Framing {
    content_type: "multipart/mixed;boundary=fr",
    before: b"--fr\r\nContent-Type: application/sdp\r\n\r\n",
    after: b"\r\n--fr\r\nContent-Type: application/vnd.example.data\r\n\
             Content-Disposition: signal;handling=optional\r\n\r\n\
             \x01\x00\xff\r\n\x83\xfe\r\n--fr--\r\nan epilogue",
};

/// The description the last of two alternatives (RFC 2046 §5.1.4).
const LAST_ALTERNATIVE: Framing = Framing {
    content_type: "multipart/alternative;boundary=fr",
    before: b"--fr\r\nContent-Type: text/plain\r\n\r\nplain\r\n\
              --fr\r\nContent-Type: application/sdp\r\n\r\n",
    after: b"\r\n--fr--\r\n",
};

/// The description in an alternative body inside a mixed one.
const NESTED: Framing = Framing {
    content_type: "multipart/mixed;boundary=fr",
    before: b"--fr\r\nContent-Type: multipart/alternative;boundary=in\r\n\r\n\
              --in\r\nContent-Type: text/plain\r\n\r\nplain\r\n\
              --in\r\nContent-Type: application/sdp\r\n\r\n",
    after: b"\r\n--in--\r\n--fr\r\nContent-Type: application/xml\r\n\r\n<a/>\r\n--fr--\r\n",
};

/// The description after one disposed `early-session` (RFC 3959).
const AFTER_EARLY_SESSION: Framing = Framing {
    content_type: "multipart/mixed;boundary=fr",
    before: b"--fr\r\nContent-Type: application/sdp\r\n\
              Content-Disposition: early-session;handling=optional\r\n\r\n\
              v=0\r\no=alice 7 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\n\
              t=0 0\r\nm=audio 49190 RTP/AVP 0\r\n\r\n\
              --fr\r\nContent-Type: application/sdp\r\n\r\n",
    after: b"\r\n--fr--\r\n",
};

/// A body framing no session description: its one is `early-session`.
const EARLY_SESSION_ONLY: &[u8] = b"--fr\r\nContent-Type: application/sdp\r\n\
      Content-Disposition: early-session;handling=optional\r\n\r\n\
      v=0\r\no=alice 7 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\n\
      t=0 0\r\nm=audio 49190 RTP/AVP 0\r\n\r\n--fr--\r\n";

impl Framing {
    fn body(&self, sdp: &str) -> Vec<u8> {
        [self.before, sdp.as_bytes(), self.after].concat()
    }

    /// The description `body`, typed `content_type`, holds between the
    /// octets of this framing, each of them as it left.
    fn description(&self, content_type: Option<&str>, body: &[u8]) -> String {
        let shown = String::from_utf8_lossy(body);
        assert_eq!(content_type, Some(self.content_type));
        let rest = body.strip_prefix(self.before);
        let rest = rest.unwrap_or_else(|| panic!("the octets before it changed: {shown}"));
        let sdp = rest.strip_suffix(self.after);
        let sdp = sdp.unwrap_or_else(|| panic!("the octets after it changed: {shown}"));
        String::from_utf8(sdp.to_vec()).unwrap()
    }

    fn of_request(&self, req: &SipRequest) -> String {
        self.description(req.raw(HeaderName::ContentType).next(), req.body())
    }

    fn of_response(&self, resp: &SipResponse) -> String {
        self.description(resp.raw(HeaderName::ContentType).next(), resp.body())
    }
}

/// Alice's description, the `version`th of her session, at `port`.
fn alice(version: u64, port: u16) -> String {
    format!(
        "v=0\r\no=alice 2890844526 {version} IN IP4 192.0.2.10\r\ns=-\r\n\
         c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n"
    )
}

/// Bob's description, the `version`th of his session, at `port`.
fn bob(version: u64, port: u16) -> String {
    format!(
        "v=0\r\no=bob 2808844564 {version} IN IP4 198.51.100.20\r\ns=-\r\n\
         c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n"
    )
}

/// `sdp`, one of [`alice`]'s or [`bob`]'s, received at the relay's port
/// `port` in its author's place.
pub(crate) fn on_the_relay(sdp: &str, port: u16) -> String {
    let lines = sdp.split_inclusive("\r\n").map(|line| match line.get(..2) {
        Some("c=") => "c=IN IP4 203.0.113.1\r\n".to_string(),
        Some("m=") => format!("m=audio {port} RTP/AVP 0\r\n"),
        _ => line.to_string(),
    });
    lines.collect()
}

fn at(addr: &str) -> Option<std::net::SocketAddr> {
    Some(addr.parse().unwrap())
}

/// Alice offers and bob answers under `framing`: each receives the other's
/// description on the relay side facing him, the framing as it was sent; the
/// relay holds both parties' addresses, and each hears the other through it.
async fn a_framed_call_is_anchored(name: &str, framing: &Framing) {
    let anchored = Anchored::new(name, 8).await;
    let scene = &anchored.scene;
    let offer = scene.alice.invite(&scene.bob).through(scene.b2bua.addr);
    let mut call = offer.with_body(framing.content_type, framing.body(OFFER)).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    assert_eq!(framing.of_request(uas.request()), on_the_relay(OFFER, SIDE_B), "bob is offered");
    uas.respond(200, "OK").with_body(framing.content_type, framing.body(ANSWER)).await;
    let ok = call.expect(200).await;
    assert_eq!(framing.of_response(&ok), on_the_relay(ANSWER, SIDE_A), "alice is answered");
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, at(ALICE_MEDIA));
    assert_eq!(anchored.stated(Side::B).await, at(BOB_MEDIA));

    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let heard = anchored.exchange(&alice, &bob).await;
    assert_eq!(heard, (Some(ClipName::Bob), Some(ClipName::Alice)));
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_description_framed_alone_is_anchored() {
    a_framed_call_is_anchored("framed-alone", &ALONE).await;
}

#[tokio::test(start_paused = true)]
async fn a_description_after_a_text_part_is_anchored() {
    a_framed_call_is_anchored("framed-after-text", &AFTER_TEXT).await;
}

#[tokio::test(start_paused = true)]
async fn a_description_before_a_binary_part_is_anchored() {
    a_framed_call_is_anchored("framed-before-binary", &BEFORE_BINARY).await;
}

#[tokio::test(start_paused = true)]
async fn the_last_alternative_is_anchored() {
    a_framed_call_is_anchored("framed-last-alternative", &LAST_ALTERNATIVE).await;
}

#[tokio::test(start_paused = true)]
async fn a_nested_description_is_anchored() {
    a_framed_call_is_anchored("framed-nested", &NESTED).await;
}

#[tokio::test(start_paused = true)]
async fn the_session_description_beside_an_early_session_one_is_anchored_alone() {
    a_framed_call_is_anchored("framed-after-early-session", &AFTER_EARLY_SESSION).await;
}

/// Alice's INVITE frames an `early-session` description alone, which is no
/// offer: it reaches bob octet for octet. His 200 offers and her ACK answers
/// (RFC 3264 §4), both framed and both anchored.
#[tokio::test(start_paused = true)]
async fn an_early_session_part_rides_untouched_and_the_framed_ack_answers_on_the_relay() {
    let anchored = Anchored::new("framed-early-session-only", 8).await;
    let scene = &anchored.scene;
    let framing = &BEFORE_BINARY;
    let invite = scene.alice.invite(&scene.bob).through(scene.b2bua.addr);
    let invite = invite.with_body(framing.content_type, EARLY_SESSION_ONLY.to_vec());
    let mut call = invite.send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    assert_eq!(uas.request().body().as_ref(), EARLY_SESSION_ONLY, "no session description");
    uas.respond(200, "OK").with_body(framing.content_type, framing.body(ANSWER)).await;
    let ok = call.expect(200).await;
    assert_eq!(framing.of_response(&ok), on_the_relay(ANSWER, SIDE_A), "bob's offer");
    let answer = framing.body(OFFER);
    let mut dialog = call.ack_with_body_stating(framing.content_type, &answer, &[]).await;
    let ack = scene.bob.receive("ACK").await;
    assert_eq!(framing.of_request(ack.request()), on_the_relay(OFFER, SIDE_B), "alice's answer");
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, at(ALICE_MEDIA));
    assert_eq!(anchored.stated(Side::B).await, at(BOB_MEDIA));
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// Every later exchange of a call framed: the answer in a reliable 183, an
/// offer in its PRACK, in an UPDATE and in a re-INVITE, each answered in a
/// 2xx. Each description crosses on the relay, and the relay follows each
/// party to the address it states.
#[tokio::test(start_paused = true)]
async fn every_framed_exchange_after_the_invite_is_anchored() {
    let anchored = Anchored::new("framed-later-exchanges", 8).await;
    let scene = &anchored.scene;
    let framing = &BEFORE_BINARY;
    let framed = |sdp: &str| framing.body(sdp);
    let invite = scene.alice.invite(&scene.bob).with_sdp(&alice(1, 49170));
    let invite = invite.with_header("Supported", "100rel").through(scene.b2bua.addr);
    let mut call = invite.send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let answer = bob(1, 5004);
    let progress = uas.respond(183, "Session Progress").reliable(1);
    progress.with_body(framing.content_type, framed(&answer)).await;
    let shown = call.expect(183).await;
    assert_eq!(framing.of_response(&shown), on_the_relay(&answer, SIDE_A), "the 183");

    let body = Some((framing.content_type.to_string(), framed(&alice(2, 49172))));
    let (mut prack, _) = call.try_prack_carrying(&shown, body).await.unwrap();
    let mut asked = scene.bob.receive("PRACK").await;
    let offered = framing.of_request(asked.request());
    assert_eq!(offered, on_the_relay(&alice(2, 49172), SIDE_B), "the PRACK");
    asked.respond(200, "OK").with_body(framing.content_type, framed(&bob(2, 5006))).await;
    let ok = prack.expect(200).await;
    assert_eq!(framing.of_response(&ok), on_the_relay(&bob(2, 5006), SIDE_A), "its 200");

    let ringing = shown.to().tag().unwrap();
    let update = call.send_request(InDialogMethod::Update).with_to_tag(ringing);
    let update = update.with_body(framing.content_type, framed(&alice(3, 49174)));
    let mut update = update.send().await;
    let mut asked = scene.bob.receive("UPDATE").await;
    let offered = framing.of_request(asked.request());
    assert_eq!(offered, on_the_relay(&alice(3, 49174), SIDE_B), "the UPDATE");
    asked.respond(200, "OK").with_body(framing.content_type, framed(&bob(3, 5008))).await;
    let ok = update.expect(200).await;
    assert_eq!(framing.of_response(&ok), on_the_relay(&bob(3, 5008), SIDE_A), "its 200");

    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    let reinvite = dialog.send_request(InDialogMethod::Invite);
    let reinvite = reinvite.with_body(framing.content_type, framed(&alice(4, 49176)));
    let mut reinvite = reinvite.send_cancellable().await;
    let mut asked = scene.bob.receive("INVITE").await;
    let offered = framing.of_request(asked.request());
    assert_eq!(offered, on_the_relay(&alice(4, 49176), SIDE_B), "the re-INVITE");
    asked.respond(200, "OK").with_body(framing.content_type, framed(&bob(4, 5010))).await;
    let ok = reinvite.expect(200).await;
    assert_eq!(framing.of_response(&ok), on_the_relay(&bob(4, 5010), SIDE_A), "its 200");
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, at("192.0.2.10:49176"));
    assert_eq!(anchored.stated(Side::B).await, at("198.51.100.20:5010"));
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// A route attaching a part to alice's bare offer: bob's INVITE frames the
/// two, her description on the relay, the part as the route states it.
#[tokio::test(start_paused = true)]
async fn an_offer_beside_a_part_the_route_attaches_is_anchored() {
    const DATA: &[u8] = &[0x77, 0x00, 0xff, 0x0d, 0x0a, 0x2d, 0x2d];
    let anchored = Anchored::with("framed-attached-part", 8, |bob_port| {
        let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
            let mut route = route_to("127.0.0.1", bob_port);
            let part = MultipartPart::new("application/vnd.example.data", DATA.to_vec());
            route.update_body = BodyUpdate::AttachParts(vec![part]);
            NewCallResponse::Route(route)
        });
        B2buaSut::builder(Arc::new(decision.build()))
    })
    .await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr);
    let mut call = invite.send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let typed = uas.request().header::<MediaType>().unwrap().unwrap();
    let boundary = typed.param("boundary").and_then(ParamValue::as_str).unwrap();
    let body = uas.request().body();
    let parts = decompose_multipart(body, boundary).unwrap();
    let held: Vec<&[u8]> = parts.iter().map(|p| &body[p.offset..][..p.len]).collect();
    assert_eq!(held, [on_the_relay(OFFER, SIDE_B).as_bytes(), DATA]);
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, at(ALICE_MEDIA));
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// Alice's framed offer holds a video line then the audio one. Bob's 180,
/// with no description, states `P-Early-Media` a line at a time (RFC 5009
/// §8), `inactive` for the video and `sendonly` for the audio: the audio
/// line's holds, the anchored stream's place read from her offer.
#[tokio::test(start_paused = true)]
async fn a_framed_offer_gives_the_place_of_the_anchored_stream() {
    let anchored = Anchored::new("framed-early-media-line", 8).await;
    let scene = &anchored.scene;
    let framing = &AFTER_TEXT;
    let video = "m=video 51372 RTP/AVP 31\r\nm=audio";
    let offer = OFFER.replace("m=audio", video);
    let answer = ANSWER.replace("m=audio", &video.replace("51372", "0"));
    let invite = scene.alice.invite(&scene.bob).through(scene.b2bua.addr);
    let invite = invite.with_body(framing.content_type, framing.body(&offer));
    let mut call = invite.send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(&answer).await;
    call.expect(183).await;
    let stated = "inactive, sendonly";
    uas.respond(180, "Ringing").with_header("P-Early-Media", stated).await;
    call.expect(180).await;
    scene.h.advance(HOP).await;
    let told = anchored.commands().into_iter().rev().find_map(|command| match command {
        AnchorCommand::Far(far) if far.side == AnchorSideId::Callee => Some(far.direction),
        _ => None,
    });
    assert_eq!(told, Some(Direction::SendOnly), "the audio line's direction");
    uas.respond(200, "OK").with_sdp(&answer).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}
