//! A decision's statements and advertisements by message kind
//! (`StatedHeaders::by_kind`, `AdvertiseCapabilitiesFeature::by_kind`): a
//! statement rides the messages its kind names on its face, after the wider
//! scopes and resolved against what they left; a kind's advertised halves
//! stand on the message it names where the face's declaration is read, the
//! face's own halves beside them, and every other message keeps the face's
//! set or the relayed one.

use std::net::SocketAddr;
use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{HeaderUpdate, NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::{
    AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement, KindStatement,
    StatedHeaders,
};
use call::message_kind::{Face, MessageKind, RequestKind, Statuses};
use scenario_harness::RunReport;
use sip_message::header::HeaderName;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE_REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
const BOB_REANSWER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";
const BOB_REOFFER: &str = "v=0\r\no=bob 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20004 RTP/AVP 0\r\n";
const ALICE_REANSWER: &str = "v=0\r\no=alice 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10004 RTP/AVP 0\r\n";

/// The scene whose every route is shaped by `decide`.
async fn scene(name: &str, decide: fn(&mut RouteDecision)) -> B2buaScene {
    B2buaScene::with_b2bua(name, move |bob_port| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob_port);
                decide(&mut route);
                NewCallResponse::Route(route)
            })
            .build();
        B2buaSut::builder(Arc::new(engine))
    })
    .await
}

fn statement(kind: MessageKind, toward: Option<Face>, name: &str, line: &str) -> KindStatement {
    KindStatement { kind, toward, headers: [(name.to_string(), HeaderUpdate::line(line))].into() }
}

fn answers_to_the_dialog_creating_invite(statuses: Statuses) -> MessageKind {
    MessageKind::Response { to: RequestKind::DialogCreatingInvite, statuses }
}

fn tokens(v: &[&str]) -> Option<Vec<String>> {
    Some(v.iter().map(|t| t.to_string()).collect())
}

/// One datagram the SUT sent, parsed.
struct Sent {
    start: String,
    cseq: String,
    msg: SipMessage,
}

impl Sent {
    fn lines(&self, name: &str) -> Vec<String> {
        let name = HeaderName::from(name);
        match &self.msg {
            SipMessage::Request(r) => r.raw(name).map(str::to_string).collect(),
            SipMessage::Response(r) => r.raw(name).map(str::to_string).collect(),
        }
    }

    fn what(&self) -> String {
        format!("`{}` ({})", self.start, self.cseq)
    }
}

fn sent(report: &RunReport, from: SocketAddr, to: SocketAddr) -> Vec<Sent> {
    report
        .entries()
        .iter()
        .filter(|e| e.from == from && e.to == to)
        .map(|e| {
            let msg = CustomParser::new().parse(&e.raw).expect("the SUT sends parseable SIP");
            let start = String::from_utf8_lossy(&e.raw).lines().next().unwrap_or("").to_string();
            let cseq = match &msg {
                SipMessage::Request(r) => {
                    format!("{} {}", r.cseq().seq(), r.cseq().method().as_str())
                }
                SipMessage::Response(r) => {
                    format!("{} {}", r.cseq().seq(), r.cseq().method().as_str())
                }
            };
            Sent { start, cseq, msg }
        })
        .collect()
}

/// The first copy of the `n`th transaction (from 0, in CSeq order of first
/// sight) among `messages` whose start line begins `start` and whose CSeq
/// names `method`.
#[track_caller]
fn nth<'a>(messages: &'a [Sent], start: &str, method: &str, n: usize) -> &'a Sent {
    let mut seen: Vec<&Sent> = Vec::new();
    for m in messages {
        let named = m.start.starts_with(start) && m.cseq.ends_with(&format!(" {method}"));
        if named && !seen.iter().any(|s| s.cseq == m.cseq) {
            seen.push(m);
        }
    }
    seen.get(n).copied().unwrap_or_else(|| {
        let all: Vec<String> = messages.iter().map(Sent::what).collect();
        panic!("no `{start}` ({method}) number {n} among {all:?}")
    })
}

/// `X-Stage` on every message of the call, `every` on the 1xx and on the 200
/// to the originator's INVITE restated by kind; the narrower kind, Code 200,
/// listed after the wider class.
fn staged(route: &mut RouteDecision) {
    let mut stated = StatedHeaders::default();
    stated.every_message.insert("X-Stage".into(), HeaderUpdate::line("every"));
    stated.by_kind = vec![
        statement(
            answers_to_the_dialog_creating_invite(Statuses::Class(1)),
            Some(Face::Originator),
            "X-Stage",
            "early",
        ),
        statement(
            answers_to_the_dialog_creating_invite(Statuses::Finals),
            Some(Face::Originator),
            "X-Stage",
            "final",
        ),
        statement(
            answers_to_the_dialog_creating_invite(Statuses::Code(200)),
            Some(Face::Originator),
            "X-Stage",
            "answer",
        ),
    ];
    route.features.stated_headers = Some(stated);
}

/// The 18x toward the originator takes the 1xx statement, the 200 to her
/// INVITE the one-code statement after the finals' (each resolved against the
/// every-message line), and the 200 to her re-INVITE, the 100 and every other
/// message keep the every-message line alone.
#[tokio::test(start_paused = true)]
async fn a_header_stated_for_the_18x_rides_the_180_and_not_the_200() {
    let s = scene("stated-by-kind-18x", staged).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(183, "Session Progress").await;
    call.expect(183).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut reinvite = dialog.reinvite(Some(ALICE_REOFFER)).await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let stage =
        |start: &str, method: &str, n: usize| nth(&to_alice, start, method, n).lines("X-Stage");
    assert_eq!(stage("SIP/2.0 180 ", "INVITE", 0), ["early"]);
    assert_eq!(stage("SIP/2.0 183 ", "INVITE", 0), ["early"]);
    assert_eq!(stage("SIP/2.0 200 ", "INVITE", 0), ["answer"]);
    assert_eq!(stage("SIP/2.0 100 ", "INVITE", 0), Vec::<String>::new());
    assert_eq!(stage("SIP/2.0 200 ", "INVITE", 1), ["every"], "the re-INVITE's 200");
    assert_eq!(stage("SIP/2.0 200 ", "BYE", 0), ["every"]);
    for m in sent(&report, b2bua, bob) {
        assert_eq!(m.lines("X-Stage"), ["every"], "toward the called party: {}", m.what());
    }
}

/// `X-Reinvite` on a re-INVITE sent toward the called party.
fn reinvites_toward_the_called_party(route: &mut RouteDecision) {
    let stated = StatedHeaders {
        by_kind: vec![statement(
            MessageKind::Request(RequestKind::ReInvite),
            Some(Face::Originated),
            "X-Reinvite",
            "stated",
        )],
        ..StatedHeaders::default()
    };
    route.features.stated_headers = Some(stated);
}

/// The caller's re-INVITE relayed to the called party carries the statement;
/// the dialog-creating INVITE, the ACKs, the BYE and the called party's own
/// re-INVITE relayed toward the caller carry none.
#[tokio::test(start_paused = true)]
async fn a_header_stated_for_a_reinvite_toward_the_called_party_rides_that_reinvite_alone() {
    let s = scene("stated-by-kind-reinvite", reinvites_toward_the_called_party).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut reinvite = alice_dialog.reinvite(Some(ALICE_REOFFER)).await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    alice_dialog.ack(None).await;
    s.bob.receive("ACK").await;

    let mut bob_dialog = uas.dialog();
    let mut reverse = bob_dialog.reinvite(Some(BOB_REOFFER)).await;
    s.alice.receive("INVITE").await.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
    reverse.expect(200).await;
    bob_dialog.ack(None).await;
    s.alice.receive("ACK").await;
    s.hangup(&mut alice_dialog).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_bob = sent(&report, b2bua, bob);
    let relayed = nth(&to_bob, "INVITE ", "INVITE", 1);
    assert_eq!(relayed.lines("X-Reinvite"), ["stated"]);
    for m in to_bob.iter().filter(|m| m.cseq != relayed.cseq || !m.start.starts_with("INVITE ")) {
        assert!(m.lines("X-Reinvite").is_empty(), "{} is no re-INVITE", m.what());
    }
    assert!(nth(&to_bob, "INVITE ", "INVITE", 0).lines("X-Reinvite").is_empty());
    assert!(nth(&to_bob, "BYE ", "BYE", 0).lines("X-Reinvite").is_empty());
    for m in sent(&report, b2bua, alice) {
        assert!(m.lines("X-Reinvite").is_empty(), "toward the originator: {}", m.what());
    }
}

/// The originator face declares `Supported: path`; the 2xx to her INVITE
/// declares `Supported: replaces` and `Accept: application/sdp`.
fn advertising_on_the_answer(route: &mut RouteDecision) {
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: Some(AdvertisedCapabilities {
            allow: None,
            supported: tokens(&["path"]),
            accept: None,
        }),
        toward_originated: None,
        by_kind: vec![KindAdvertisement {
            kind: answers_to_the_dialog_creating_invite(Statuses::Class(2)),
            toward: Face::Originator,
            set: AdvertisedCapabilities {
                allow: None,
                supported: tokens(&["replaces"]),
                accept: tokens(&["application/sdp"]),
            },
        }],
    });
}

/// The advertising scene's call: the callee rings and answers advertising its
/// own `Supported` and `Accept`, then re-INVITEs the caller. Returns what the
/// SUT sent the caller.
async fn advertised_call(name: &str) -> Vec<Sent> {
    let s = scene(name, advertising_on_the_answer).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_header("Supported", "norefersub").await;
    call.expect(180).await;
    uas.respond(200, "OK")
        .with_header("Supported", "norefersub")
        .with_header("Accept", "text/plain")
        .with_sdp(ANSWER)
        .await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut bob_dialog = uas.dialog();
    let mut reverse = bob_dialog.reinvite(Some(BOB_REANSWER)).await;
    s.alice.receive("INVITE").await.respond(200, "OK").with_sdp(ALICE_REOFFER).await;
    reverse.expect(200).await;
    bob_dialog.ack(None).await;
    s.alice.receive("ACK").await;
    s.hangup(&mut alice_dialog).await;

    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    sent(&report, b2bua, alice)
}

/// The 200 to the originator's INVITE advertises the kind's `Supported`; the
/// 180 relays the callee's own, which no declaration reaches; the callee's
/// re-INVITE toward the originator takes the face's.
#[tokio::test(start_paused = true)]
async fn a_supported_declared_for_the_2xx_rides_the_200_and_the_180_keeps_the_relayed_one() {
    let to_alice = advertised_call("advertised-by-kind-supported").await;
    let supported = |start: &str| nth(&to_alice, start, "INVITE", 0).lines("Supported");
    assert_eq!(supported("SIP/2.0 200 "), ["replaces"]);
    assert_eq!(supported("SIP/2.0 180 "), ["norefersub"]);
    assert_eq!(supported("INVITE "), ["path"]);
}

/// The 200 to the originator's INVITE advertises the kind's `Accept` in place
/// of the callee's; the re-INVITE toward her, which no kind names, states none.
#[tokio::test(start_paused = true)]
async fn an_accept_declared_for_the_2xx_rides_the_200() {
    let to_alice = advertised_call("advertised-by-kind-accept").await;
    assert_eq!(nth(&to_alice, "SIP/2.0 200 ", "INVITE", 0).lines("Accept"), ["application/sdp"]);
    assert!(nth(&to_alice, "INVITE ", "INVITE", 0).lines("Accept").is_empty());
}

/// The originated face declares `Accept: application/sdp`.
fn accepting_toward_the_called_party(route: &mut RouteDecision) {
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: Some(AdvertisedCapabilities {
            allow: None,
            supported: None,
            accept: tokens(&["application/sdp"]),
        }),
        by_kind: Vec::new(),
    });
}

/// A face's declared `Accept` stands over the caller's on the dialled INVITE
/// and on her relayed re-INVITE; an ACK, which admits none (RFC 3261 §20
/// Table 2), carries none.
#[tokio::test(start_paused = true)]
async fn a_faces_declared_accept_rides_every_request_that_admits_one() {
    let s = scene("advertised-face-accept", accepting_toward_the_called_party).await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Accept", "text/plain")
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut reinvite = dialog
        .send_request(sip_message::generators::InDialogMethod::Invite)
        .with_sdp(ALICE_REOFFER)
        .with_header("Accept", "text/plain")
        .send()
        .await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    let (b2bua, bob) = (s.b2bua.addr, s.bob.addr());
    let report = s.finish().await;
    let to_bob = sent(&report, b2bua, bob);
    assert_eq!(nth(&to_bob, "INVITE ", "INVITE", 0).lines("Accept"), ["application/sdp"]);
    assert_eq!(nth(&to_bob, "INVITE ", "INVITE", 1).lines("Accept"), ["application/sdp"]);
    for ack in to_bob.iter().filter(|m| m.start.starts_with("ACK ")) {
        assert!(ack.lines("Accept").is_empty(), "{}", ack.what());
    }
}

/// The numbering-plan scene: each call's `X-Api-Call` plan is its decision.
async fn plan_scene(name: &str) -> B2buaScene {
    B2buaScene::with_b2bua(name, |_bob_port| {
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::numbering_plan()))
    })
    .await
}

/// A decision's statement by kind as its JSON states it: the kind externally
/// tagged in kebab-case, the face by name.
#[tokio::test(start_paused = true)]
async fn a_plan_states_a_header_by_kind_in_its_json_form() {
    let s = plan_scene("stated-by-kind-plan").await;
    let plan = serde_json::json!({
        "destination": {"host": "127.0.0.1", "port": b2bua_harness::BOB_PORT},
        "stated_headers": {"by_kind": [{
            "kind": {"response": {"to": "dialog-creating-invite", "statuses": {"class": 1}}},
            "toward": "originator",
            "headers": {"X-Ring": ["ringing"]},
        }, {
            "kind": {"request": {"method": "BYE"}},
            "headers": {"X-Bye": ["bye"]},
        }]},
    })
    .to_string();
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    assert_eq!(nth(&to_alice, "SIP/2.0 180 ", "INVITE", 0).lines("X-Ring"), ["ringing"]);
    assert!(nth(&to_alice, "SIP/2.0 200 ", "INVITE", 0).lines("X-Ring").is_empty());
    assert_eq!(nth(&sent(&report, b2bua, bob), "BYE ", "BYE", 0).lines("X-Bye"), ["bye"]);
}
