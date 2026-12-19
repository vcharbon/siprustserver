//! The rewrite point (ADR-0078): every message a call sends passes the
//! configuration's function just before it leaves. A marking point writes,
//! on each message, one `X-Outbound` line naming what it was handed: the
//! message's kind, its provenance, the leg it carries forward and the face
//! it goes to. Every message class of a call, each way, carries its own
//! ([`classes`]), the answers the router sends outside a turn included
//! ([`side_paths`]); the messages the transaction layer builds on its own
//! carry none. A point that edits nothing leaves the wire byte for byte, the
//! point reads the configuration of the generation the call pinned, its
//! notes reach the embedder's sink, and an edit the stack refuses leaves the
//! message as built, noted ([`seam`]).

mod classes;
mod compact_forms;
mod fenced;
mod router_answers;
mod seam;
mod sent_again;
mod side_paths;

use std::net::SocketAddr;

use b2bua::rewrite::{Edit, Outbound, Provenance, Rewrite};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::message_kind::Face;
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

/// The line the marking point writes.
const MARK: &str = "X-Outbound";

/// The leg the scene's caller holds, and the one its first route dials.
const A_LEG: &str = "a";
const B_LEG: &str = "b-1";

/// What `out` was handed, as one line: `<kind>; <provenance>; from=<leg>;
/// <face>`. A request's kind is its method, a response's its status and the
/// method it answers, each followed by `creating` where it creates its
/// dialog or answers the request that does.
fn mark_of(out: &Outbound<'_>) -> String {
    let creating = if out.sent.creates_dialog { " creating" } else { "" };
    let kind = match out.sent.status {
        None => format!("{}{creating}", out.sent.method),
        Some(status) => format!("{status} {}{creating}", out.sent.method),
    };
    let provenance = match out.provenance {
        Provenance::Relayed => "relayed",
        Provenance::Authored => "authored",
        Provenance::Probe => "probe",
    };
    let from = out.from_leg.unwrap_or("none");
    let face = match out.face {
        Face::Originator => "originator",
        Face::Originated => "originated",
    };
    format!("{kind}; {provenance}; from={from}; {face}")
}

/// The marking point: [`MARK`] set to [`mark_of`] on every message.
fn marking(out: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set(MARK, vec![mark_of(out)])], notes: Vec::new() }
}

/// The scene whose SUT routes every call to bob, its rewrite point `point`.
async fn scene(name: &str, point: b2bua::rewrite::OutboundRewrite) -> B2buaScene {
    B2buaScene::with_b2bua(name, move |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob).tune(move |c| c.outbound_rewrite = Some(point))
    })
    .await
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

    fn mark(&self) -> Vec<String> {
        self.lines(MARK)
    }

    fn what(&self) -> String {
        format!("`{}` ({})", self.start, self.cseq)
    }
}

/// Every datagram `from` sent `to`, in order.
fn sent(report: &RunReport, from: SocketAddr, to: SocketAddr) -> Vec<Sent> {
    report
        .entries()
        .iter()
        .filter(|e| e.from == from && e.to == to)
        .map(|e| {
            let msg = CustomParser::new().parse(&e.raw).expect("the SUT sends parseable SIP");
            let start = String::from_utf8_lossy(&e.raw).lines().next().unwrap_or("").to_string();
            let cseq = match &msg {
                SipMessage::Request(r) => format!("{} {}", r.cseq().seq(), r.cseq().method()),
                SipMessage::Response(r) => format!("{} {}", r.cseq().seq(), r.cseq().method()),
            };
            Sent { start, cseq, msg }
        })
        .collect()
}

/// Every copy among `messages` whose start line begins `start` and whose
/// CSeq is `cseq`, or names the method `cseq` names after a space; at least
/// one.
#[track_caller]
fn copies<'a>(messages: &'a [Sent], start: &str, cseq: &str) -> Vec<&'a Sent> {
    let named = |m: &Sent| m.cseq == cseq || (cseq.starts_with(' ') && m.cseq.ends_with(cseq));
    let found: Vec<&Sent> =
        messages.iter().filter(|m| m.start.starts_with(start) && named(m)).collect();
    assert!(!found.is_empty(), "no `{start}` ({cseq}) among {:?}", whats(messages));
    found
}

fn whats(messages: &[Sent]) -> Vec<String> {
    messages.iter().map(Sent::what).collect()
}

/// Every copy of the message `start` (`cseq`) among `messages` carries the
/// one mark `expected`.
#[track_caller]
fn assert_marked(messages: &[Sent], start: &str, cseq: &str, expected: &str) {
    for copy in copies(messages, start, cseq) {
        assert_eq!(copy.mark(), [expected], "{}", copy.what());
    }
}

/// Every copy of the message `start` (`cseq`) among `messages` carries no
/// mark: the point was not handed it.
#[track_caller]
fn assert_unmarked(messages: &[Sent], start: &str, cseq: &str) {
    for copy in copies(messages, start, cseq) {
        assert!(copy.mark().is_empty(), "{} carries {:?}", copy.what(), copy.mark());
    }
}
