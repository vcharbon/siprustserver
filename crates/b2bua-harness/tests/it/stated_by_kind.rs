//! A decision's statements and advertisements by message kind
//! (`StatedHeaders::by_kind`, `AdvertiseCapabilitiesFeature::by_kind`): a
//! statement rides the messages its kind names on its face, after the wider
//! scopes and resolved against what they left ([`headers`]), the answers the
//! stack builds itself included ([`stack_answers`]); a kind's
//! advertised halves stand on the message it names where the face's
//! declaration is read, the face's own halves beside them, and every other
//! message keeps the face's set or the relayed one ([`advertised`]), a
//! relayed re-INVITE ([`relayed_requests`]), a re-INVITE a service sends
//! ([`stack_requests`]) and the legs a service dials ([`media_leg`])
//! included.

mod advertised;
mod headers;
mod media_leg;
mod relayed_requests;
mod stack_answers;
mod stack_requests;

use std::net::SocketAddr;
use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{HeaderUpdate, NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua::rules::ServiceDef;
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::KindStatement;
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
    scene_with(name, decide, Vec::new()).await
}

/// [`scene`] with `services` loaded.
async fn scene_with(
    name: &str,
    decide: fn(&mut RouteDecision),
    services: Vec<ServiceDef>,
) -> B2buaScene {
    B2buaScene::with_b2bua(name, move |bob_port| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob_port);
                decide(&mut route);
                NewCallResponse::Route(route)
            })
            .build();
        B2buaSut::builder(Arc::new(engine)).services(services)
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
