//! A release reroute joins the replacement callee C to the caller A's session
//! as it stands at the reroute, not as her INVITE described it (RFC 3725
//! §4.1, flow I).
//!
//! A changes her session after her INVITE: a re-INVITE moves her audio port,
//! narrows her audio formats or takes her video stream down to port 0 (RFC
//! 3264 §8.2, §8.3), or B puts her on hold (§8.4). The call's maximum duration
//! then fires and the release consult routes the call to C. The INVITE dialling
//! C makes no offer: C offers in its 2xx, the re-INVITE to A carries that offer,
//! she answers it from the session she holds, and the ACK of C's 2xx carries
//! her answer (RFC 3261 §13.2.2.4). What her INVITE or the route put beside
//! her session description still rides. A 2xx of C's that makes no offer (RFC
//! 3261 §13.2.1 has it make one) leaves nothing to offer A: the reroute fails.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    BodyUpdate, CallReleaseResponse, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::{CdrEventType, ReleaseEventKind};
use scenario_harness::{Agent, Dialog, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::{HeaderName, MediaType, ParamValue};
use sip_message::parser::custom::CustomParser;
use sip_message::{compose_multipart, decompose_multipart, MultipartPart, SipMessage, SipParser};

use crate::common::sdp::apart_from_origin;

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(60);
/// The release consult and the replacement INVITE are out, inside that
/// INVITE's first retransmission interval.
const PAST_THE_CAP: Duration = Duration::from_millis(60_020);
/// Past every round trip of the reroute on the harness's 1 ms hops.
const SETTLED: Duration = Duration::from_millis(100);

/// What a party states of its session: an audio stream and a video stream.
#[derive(Clone, Copy)]
struct Media {
    audio_port: u16,
    formats: &'static [&'static str],
    video_port: u16,
    direction: &'static str,
}

/// A's session in her INVITE.
const ALICE: Media =
    Media { audio_port: 10000, formats: &["0", "8"], video_port: 10100, direction: "sendrecv" };
const BOB: Media = Media { audio_port: 20000, video_port: 20100, ..ALICE };
const CAROL: Media = Media { audio_port: 30000, video_port: 30100, ..ALICE };

/// `media` as `user`'s description number `version`.
fn sdp(user: &str, version: u32, media: Media) -> String {
    let rtpmaps: String = media
        .formats
        .iter()
        .map(|f| match *f {
            "0" => "a=rtpmap:0 PCMU/8000\r\n",
            _ => "a=rtpmap:8 PCMA/8000\r\n",
        })
        .collect();
    let video = match media.video_port {
        0 => "m=video 0 RTP/AVP 96\r\n".to_string(),
        port => format!(
            "m=video {port} RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na={}\r\n",
            media.direction
        ),
    };
    format!(
        "v=0\r\no={user} 1 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {} RTP/AVP {}\r\n{rtpmaps}a={}\r\n{video}",
        media.audio_port,
        media.formats.join(" "),
        media.direction,
    )
}

/// The entity part stated beside a description.
fn data_part() -> MultipartPart {
    MultipartPart::new("application/vnd.example.data", b"beside the offer".to_vec())
        .with_header("Content-Disposition", "signal;handling=optional")
}

/// The A-B call, its maximum duration routed to C by the release consult.
struct Call {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
}

/// A INVITEs B with `offer` typed `content_type` and he answers. The release
/// consult's route to C states `body`.
async fn connected(name: &str, (content_type, offer): (&str, Vec<u8>), body: BodyUpdate) -> Call {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let carol = h.agent_auto("carol").await;
    let (b, c) = (bob.addr(), carol.addr());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let mut r = route_to(&b.ip().to_string(), b.port());
            r.features.platform.max_duration_ms = CAP.as_millis() as i64;
            r.callback_context = Some("ctx-release".into());
            r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(r)
        })
        .on_release(move |_req| {
            let mut r = route_to(&c.ip().to_string(), c.port());
            r.update_body = body.clone();
            ReleaseOutcome::Respond(CallReleaseResponse::Route(r))
        })
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .tune(|c| c.keepalive_interval_sec = 3_600)
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let to_bob = alice.invite(&bob).with_body(content_type, offer).through(b2bua.addr);
    let mut call = to_bob.send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&sdp("bob", 1, BOB)).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let bob_dialog = uas.dialog();
    Call { h, b2bua, alice, bob, carol, alice_dialog, bob_dialog }
}

/// [`connected`] on A's offer alone, the route to C stating no body.
async fn connected_on_her_offer(name: &str) -> Call {
    let offer = ("application/sdp", sdp("alice", 1, ALICE).into_bytes());
    connected(name, offer, BodyUpdate::Keep).await
}

impl Call {
    /// A re-INVITEs B with her session as `now`, which he answers.
    async fn caller_changes_to(&mut self, now: Media) {
        let offer = sdp("alice", 2, now);
        let bobs = Media { audio_port: BOB.audio_port, ..now };
        let video_port = if now.video_port == 0 { 0 } else { BOB.video_port };
        let mut reoffer = self.alice_dialog.request(InDialogMethod::Invite, Some(&offer)).await;
        let mut at_bob = self.bob.receive("INVITE").await;
        at_bob.respond(200, "OK").with_sdp(&sdp("bob", 2, Media { video_port, ..bobs })).await;
        reoffer.expect(200).await;
        self.alice_dialog.ack(None).await;
        self.bob.receive("ACK").await;
    }

    /// B holds A: his re-INVITE offers both streams inactive, and so she
    /// answers.
    async fn callee_holds(&mut self) {
        let offer = sdp("bob", 2, Media { direction: "inactive", ..BOB });
        let mut hold = self.bob_dialog.request(InDialogMethod::Invite, Some(&offer)).await;
        let mut at_alice = self.alice.receive("INVITE").await;
        let held = sdp("alice", 2, Media { direction: "inactive", ..ALICE });
        at_alice.respond(200, "OK").with_sdp(&held).await;
        hold.expect(200).await;
        self.bob_dialog.ack(None).await;
        self.alice.receive("ACK").await;
    }

    /// The maximum duration fires and C receives its INVITE.
    async fn replacement_dialled(&self) -> ServerTxn {
        self.h.advance(PAST_THE_CAP).await;
        self.carol.receive("INVITE").await
    }

    /// C answers `dialled` with `carols` session, A answers the re-INVITE that
    /// carries it with `hers`, and C receives the ACK of its 2xx.
    async fn realigned(&self, dialled: &mut ServerTxn, carols: Media, hers: &str) {
        let carols = sdp("carol", 7, carols);
        dialled.respond(200, "OK").with_sdp(&carols).await;
        let mut realign = self.alice.receive("INVITE").await;
        assert_eq!(
            apart_from_origin(&String::from_utf8_lossy(realign.request().body())),
            apart_from_origin(&carols),
            "A is offered C's session",
        );
        realign.respond(200, "OK").with_sdp(hers).await;
        self.alice.receive("ACK").await;
        self.carol.receive("ACK").await;
    }

    /// Every session description of A's side C was told, in order, apart from
    /// its origin.
    fn told_to_carol(&self) -> Vec<String> {
        self.h
            .wire_entries()
            .into_iter()
            .filter(|e| e.from == self.b2bua.addr && e.to == self.carol.addr())
            .filter_map(|e| match CustomParser::new().parse(&e.raw) {
                Ok(SipMessage::Request(r)) => {
                    r.sdp().map(|s| apart_from_origin(&String::from_utf8_lossy(s)))
                }
                _ => None,
            })
            .collect()
    }

    /// B is BYEd, A's BYE reaches C and the call reaps, its reroute completed.
    async fn goes_on_with_carol(mut self) {
        self.bob.receive("BYE").await.respond(200, "OK").await;
        let mut bye = self.alice_dialog.bye().await;
        self.carol.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        self.assert_cdr_states("release-reroute-completed");
        let _ = self.h.finish().await;
    }

    fn assert_cdr_states(&self, reason: &str) {
        let records = self.b2bua.cdr_records();
        let reasons: Vec<(CdrEventType, Option<String>)> = records
            .iter()
            .flat_map(|r| &r.events)
            .map(|e| (e.event_type, e.reason.clone()))
            .collect();
        assert!(
            reasons.iter().any(|(_, r)| r.as_deref() == Some(reason)),
            "the CDR states {reason}: {reasons:?}"
        );
    }
}

/// A changes her session to `now`, then the call is rerouted: C is told her
/// session as `now` states it and nothing else of hers, though it offered
/// every stream and format of its own.
async fn the_replacement_is_told_her_session_as_it_stands(name: &str, now: Media) {
    let mut t = connected_on_her_offer(name).await;
    t.caller_changes_to(now).await;
    let mut dialled = t.replacement_dialled().await;
    let hers = sdp("alice", 3, now);
    t.realigned(&mut dialled, CAROL, &hers).await;
    assert_eq!(t.told_to_carol(), [apart_from_origin(&hers)], "A's session as she holds it now");
    t.goes_on_with_carol().await;
}

#[tokio::test(start_paused = true)]
async fn a_moved_port_is_the_one_the_replacement_is_told() {
    let moved = Media { audio_port: 10010, ..ALICE };
    the_replacement_is_told_her_session_as_it_stands("reroute-session-port", moved).await;
}

#[tokio::test(start_paused = true)]
async fn narrowed_formats_are_the_ones_the_replacement_is_told() {
    let narrowed = Media { formats: &["8"], ..ALICE };
    the_replacement_is_told_her_session_as_it_stands("reroute-session-formats", narrowed).await;
}

/// C offers a live video stream; A's is down.
#[tokio::test(start_paused = true)]
async fn a_stream_taken_down_stays_down_toward_the_replacement() {
    let voice_alone = Media { video_port: 0, ..ALICE };
    the_replacement_is_told_her_session_as_it_stands("reroute-session-video", voice_alone).await;
}

/// B held A before the reroute. C offers live media: the hold was B's, so A
/// takes it up on the port she moves to, and both legs are live.
#[tokio::test(start_paused = true)]
async fn a_held_caller_takes_up_the_replacements_live_media() {
    let mut t = connected_on_her_offer("reroute-session-held").await;
    t.callee_holds().await;
    let mut dialled = t.replacement_dialled().await;
    let live = sdp("alice", 3, Media { audio_port: 10020, ..ALICE });
    t.realigned(&mut dialled, CAROL, &live).await;
    assert_eq!(t.told_to_carol(), [apart_from_origin(&live)], "A's live session");
    t.goes_on_with_carol().await;
}

/// `dialled` carries [`data_part`] as its whole body.
fn assert_the_part_is_the_body(dialled: &ServerTxn) {
    let lines = |name: HeaderName| -> Vec<String> {
        dialled.request().raw(name).map(str::to_string).collect()
    };
    let part = data_part();
    assert_eq!(
        String::from_utf8_lossy(dialled.request().body()),
        String::from_utf8_lossy(&part.payload),
        "the part rides alone"
    );
    assert_eq!(lines(HeaderName::ContentType), [part.content_type]);
    assert_eq!(lines(HeaderName::ContentDisposition), ["signal;handling=optional"]);
}

/// The parts the route attaches ride alone: they are what it states of the
/// body, and A's session description is not theirs to bring.
#[tokio::test(start_paused = true)]
async fn the_parts_the_route_attaches_ride_without_her_description() {
    let offer = ("application/sdp", sdp("alice", 1, ALICE).into_bytes());
    let parts = BodyUpdate::AttachParts(vec![data_part()]);
    let t = connected("reroute-session-attached-parts", offer, parts).await;
    let mut dialled = t.replacement_dialled().await;
    assert_the_part_is_the_body(&dialled);
    t.realigned(&mut dialled, CAROL, &sdp("alice", 2, ALICE)).await;
    t.goes_on_with_carol().await;
}

/// The parts A's INVITE framed beside her description still ride, without it.
#[tokio::test(start_paused = true)]
async fn the_parts_beside_her_description_ride_without_it() {
    let description = MultipartPart::new("application/sdp", sdp("alice", 1, ALICE).into_bytes());
    let framed =
        compose_multipart("multipart/mixed", &[description, data_part()]).expect("the parts frame");
    let offer = (framed.content_type.as_str(), framed.body.clone());
    let t = connected("reroute-session-her-parts", offer, BodyUpdate::Keep).await;
    let mut dialled = t.replacement_dialled().await;
    assert_the_part_is_the_body(&dialled);
    t.realigned(&mut dialled, CAROL, &sdp("alice", 2, ALICE)).await;
    t.goes_on_with_carol().await;
}

/// Two parts left once her description is out keep their framing: one
/// `multipart/mixed` body in the INVITE to C, each part headed as she headed
/// it.
#[tokio::test(start_paused = true)]
async fn two_parts_beside_her_description_ride_framed_without_it() {
    let description = MultipartPart::new("application/sdp", sdp("alice", 1, ALICE).into_bytes());
    let named = MultipartPart::new("application/vnd.example.note", b"named".to_vec())
        .with_header("Content-ID", "<note@example.com>");
    let framed = compose_multipart("multipart/mixed", &[description, data_part(), named.clone()])
        .expect("the parts frame");
    let offer = (framed.content_type.as_str(), framed.body.clone());
    let t = connected("reroute-session-her-two-parts", offer, BodyUpdate::Keep).await;
    let mut dialled = t.replacement_dialled().await;

    let to_carol = dialled.request();
    let typed = to_carol.header::<MediaType>().expect("a Content-Type").expect("it reads");
    assert!(typed.is("multipart/mixed"), "{}", typed.token());
    assert_eq!(to_carol.raw(HeaderName::MimeVersion).collect::<Vec<_>>(), ["1.0"]);
    let boundary = typed.param("boundary").and_then(ParamValue::as_str).expect("a boundary");
    let parts: Vec<MultipartPart> = decompose_multipart(to_carol.body(), boundary)
        .expect("C reads the parts")
        .iter()
        .map(|p| MultipartPart {
            content_type: p.content_type().to_string(),
            headers: p.entity_headers(),
            payload: to_carol.body()[p.offset..p.offset + p.len].to_vec(),
        })
        .collect();
    assert_eq!(parts, [data_part(), named], "her parts as she headed them, the description out");

    t.realigned(&mut dialled, CAROL, &sdp("alice", 2, ALICE)).await;
    t.goes_on_with_carol().await;
}

/// C's 2xx makes no offer, carrying `body` (its type and text) or nothing: A
/// is not re-INVITEd, C is ACKed once and BYEd, and the reroute fails, ending
/// the call on A and B with one CDR.
async fn a_2xx_making_no_offer(name: &str, body: Option<(&str, &str)>) {
    let t = connected_on_her_offer(name).await;
    let mut dialled = t.replacement_dialled().await;
    match body {
        Some((content_type, text)) => {
            dialled.respond(200, "OK").with_body(content_type, text.as_bytes().to_vec()).await;
        }
        None => dialled.respond(200, "OK").await,
    }
    t.h.advance(SETTLED).await;
    let sent = |to: &Agent, start: &[u8]| {
        let wire = t.h.wire_entries();
        wire.iter().filter(|e| e.to == to.addr() && e.raw.starts_with(start)).count()
    };
    assert_eq!(sent(&t.alice, b"INVITE "), 0, "no offer reached the stack: A is not re-INVITEd");
    let ack = t.carol.receive("ACK").await;
    assert!(ack.request().body().is_empty(), "no offer, no answer in the ACK");
    for party in [&t.carol, &t.alice, &t.bob] {
        party.receive("BYE").await.respond(200, "OK").await;
    }
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    assert_eq!(sent(&t.carol, b"ACK "), 1, "one ACK of C's 2xx");
    assert_eq!(t.b2bua.cdr_records().len(), 1, "one CDR");
    t.assert_cdr_states("release-reroute-failed");
    let _ = t.h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_2xx_making_no_offer_fails_the_reroute() {
    a_2xx_making_no_offer("reroute-session-no-offer", None).await;
}

#[tokio::test(start_paused = true)]
async fn a_2xx_whose_body_is_no_description_fails_the_reroute() {
    let note = ("application/xml", "<?xml version=\"1.0\"?><note>no session here</note>");
    a_2xx_making_no_offer("reroute-session-no-offer-xml", Some(note)).await;
}
