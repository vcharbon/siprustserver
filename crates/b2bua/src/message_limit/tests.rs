//! What a peer past its limit draws, and what it cannot touch.

use sip_message::{Bytes, SipMessage, SipParser, SipResponse, Transport};
use sip_net::limit::{LimitVerdict, PeerMessage};
use sip_net::stream::{Ends, PeerIdentity, Rate, TlsVersion};
use sip_net::{Arrival, PeerRates, QueueLoad};
use sip_txn::IdGen;

use super::*;
use crate::admission::Class;
use crate::ingress_brake::{build_ingress_brake_hook, IngressBrakeConfig, IngressBrakeCounters};

fn peer(name: &str) -> Arc<PeerIdentity> {
    let at = from();
    Arc::new(PeerIdentity {
        name: PeerName::new(name).expect("a name"),
        certificate: None,
        ends: Ends { local: at, peer: at },
        version: TlsVersion::V1_3,
    })
}

fn from() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 7], 40_000))
}

fn request(method: &str, n: u32, others: &str) -> Bytes {
    let to_tag = if others.contains("in-dialog") { ";tag=theirs" } else { "" };
    let others = others.replace("in-dialog", "");
    Bytes::from(format!(
        "{method} sip:bob@192.0.2.1 SIP/2.0\r\n\
         Via: SIP/2.0/TLS 192.0.2.7:5061;branch=z9hG4bK-{n}\r\nMax-Forwards: 70\r\n\
         From: <sip:alice@a.example>;tag=ours\r\nTo: <sip:bob@b.example>{to_tag}\r\n\
         Call-ID: limit-{n}\r\nCSeq: 1 {method}\r\n\
         Contact: <sip:alice@192.0.2.7:5061;transport=tls>\r\n{others}Content-Length: 0\r\n\r\n"
    ))
}

const RARELY: Rate = Rate { per_second: 1, burst: 1 };
const OFTEN: Rate = Rate { per_second: 1_000, burst: 1_000 };

struct Limited {
    hook: PreIngressHook,
    refusals: Refusals,
    braked: IngressBrakeCounters,
    traffic: Arc<Traffic>,
}

impl Limited {
    /// Ahead of a brake engaged from two messages waiting.
    fn by(limit: impl MessageLimit + 'static) -> Self {
        let refusals = Refusals::new(64, &IdGen::seeded(1));
        let braked = IngressBrakeCounters::new();
        let brake = build_ingress_brake_hook(
            IngressBrakeConfig::by_depth(5, 40),
            braked.clone(),
            refusals.clone(),
            CustomParser::new(),
            None,
        );
        let traffic = Arc::new(Traffic::default());
        let hook =
            limited(Arc::new(limit), traffic.clone(), refusals.clone(), CustomParser::new(), brake);
        Self { hook, refusals, braked, traffic }
    }

    fn read(&self, raw: Bytes, of: Option<&Arc<PeerIdentity>>, depth: usize) -> PreIngressAction {
        let mut arrival = Arrival::on_connection(raw, Transport::Tls, of.cloned());
        (self.hook)(&mut arrival, from(), QueueLoad::at_depth(depth))
    }

    fn told(&self, verdict: &str, kind: &str) -> bool {
        let row = format!(r#"peer="_overflow",verdict="{verdict}",kind="{kind}""#);
        self.traffic.prometheus_text().contains(&row)
    }
}

fn rates(calls: Rate, messages: Rate) -> PeerRates {
    PeerRates::new(calls, messages).expect("rates")
}

fn parsed(raw: &Bytes) -> SipRequest {
    match CustomParser::new().parse(raw) {
        Ok(SipMessage::Request(request)) => request,
        other => panic!("a request: {other:?}"),
    }
}

fn answer(action: PreIngressAction) -> SipResponse {
    let PreIngressAction::Reply { datagram, .. } = action else { panic!("answered: {action:?}") };
    match CustomParser::new().parse(&datagram) {
        Ok(SipMessage::Response(response)) => response,
        other => panic!("a response: {other:?}"),
    }
}

/// The caller tries elsewhere at once, and its ACK is known for one of a refusal.
#[tokio::test(start_paused = true)]
async fn a_call_past_the_rate_of_its_peer_draws_a_bare_503() {
    let (limited, a, b) = (Limited::by(rates(RARELY, OFTEN)), peer("a"), peer("b"));
    assert_eq!(limited.read(request("INVITE", 1, ""), Some(&a), 0), PreIngressAction::Accept);
    let second = request("INVITE", 2, "");
    let refused = limited.read(second.clone(), Some(&a), 0);
    let PreIngressAction::Reply { datagram, .. } = &refused else { panic!("{refused:?}") };
    assert!(!String::from_utf8_lossy(datagram).contains("Retry-After"));
    let refused = answer(refused);
    assert_eq!((refused.status(), refused.to().tag().is_some()), (503, true));
    let second = parsed(&second);
    assert!(limited.refusals.memo().refused(&second, Some(&a.name)));
    assert!(!limited.refusals.memo().refused(&second, Some(&b.name)), "of no other peer");
    assert_eq!(limited.read(request("INVITE", 3, ""), Some(&b), 0), PreIngressAction::Accept);
    assert!(limited.told("refused", "INVITE"));
}

/// The peer keeps sending the rest of its dialogs, their BYEs first.
#[tokio::test(start_paused = true)]
async fn a_request_of_a_dialog_past_the_rate_draws_a_500_that_says_when() {
    let (limited, a) = (Limited::by(rates(OFTEN, RARELY)), peer("a"));
    assert_eq!(
        limited.read(request("INFO", 1, "in-dialog"), Some(&a), 0),
        PreIngressAction::Accept
    );
    for method in ["INFO", "UPDATE", "INVITE"] {
        let refused = limited.read(request(method, 2, "in-dialog"), Some(&a), 0);
        let PreIngressAction::Reply { datagram, .. } = &refused else { panic!("{refused:?}") };
        let text = String::from_utf8_lossy(datagram).into_owned();
        assert!(text.contains("Retry-After: 5\r\n"), "{method}: {text}");
        assert_eq!(answer(refused).status(), 500, "{method}");
    }
    let reinvite = parsed(&request("INVITE", 2, "in-dialog"));
    assert!(limited.refusals.memo().refused(&reinvite, Some(&a.name)), "its ACK ends here");
    for method in ["BYE", "PRACK", "ACK"] {
        let passed = limited.read(request(method, 3, "in-dialog"), Some(&a), 0);
        assert_eq!(passed, PreIngressAction::Accept, "{method}");
    }
    let options = answer(limited.read(request("OPTIONS", 4, ""), Some(&a), 0));
    assert_eq!(options.status(), 503);
}

#[tokio::test(start_paused = true)]
async fn an_emergency_call_passes_and_meets_the_brake_as_any() {
    let (limited, a) = (Limited::by(rates(RARELY, RARELY)), peer("a"));
    let emergency = |n| request("INVITE", n, "Resource-Priority: esnet.0\r\n");
    for n in 0..5 {
        assert_eq!(limited.read(emergency(n), Some(&a), 0), PreIngressAction::Accept);
    }
    assert!(limited.told("spared", "INVITE"));
    assert_eq!(limited.read(emergency(9), Some(&a), 5), PreIngressAction::Accept);
    assert_eq!(limited.braked.emergency_bypassed(), 1);
}

/// The limit is of whoever connects: a datagram meets the brake alone. And what it passes
/// is no less refused under load.
#[tokio::test(start_paused = true)]
async fn the_brake_judges_what_the_limit_passes_and_what_it_is_not_asked() {
    let (limited, a) = (Limited::by(rates(OFTEN, OFTEN)), peer("a"));
    assert_eq!(answer(limited.read(request("INVITE", 1, ""), Some(&a), 3)).status(), 503);
    assert_eq!(limited.braked.refused(Class::Normal), 1);
    let strict = Limited::by(rates(RARELY, RARELY));
    for n in 0..5 {
        let mut datagram = Arrival::new(request("INVITE", 10 + n, ""));
        let judged = (strict.hook)(&mut datagram, from(), QueueLoad::at_depth(0));
        assert_eq!(judged, PreIngressAction::Accept);
    }
}

/// Over TCP a peer is its address: refused as one with a name is, its ACK known here.
#[tokio::test(start_paused = true)]
async fn a_peer_nobody_authenticated_is_held_to_the_limit_too() {
    let limited = Limited::by(rates(RARELY, OFTEN));
    assert_eq!(limited.read(request("INVITE", 1, ""), None, 0), PreIngressAction::Accept);
    let second = request("INVITE", 2, "");
    assert_eq!(answer(limited.read(second.clone(), None, 0)).status(), 503);
    assert!(limited.refusals.memo().refused(&parsed(&second), None));
    assert_eq!(limited.read(request("BYE", 1, "in-dialog"), None, 0), PreIngressAction::Accept);
}

struct Says(LimitVerdict);

impl MessageLimit for Says {
    fn judge(&self, _: &PeerMessage<'_>) -> LimitVerdict {
        self.0
    }
}

type Notes = Vec<(String, bool, bool, usize)>;

#[derive(Clone, Default)]
struct Noted(Arc<std::sync::Mutex<Notes>>);

impl MessageLimit for Noted {
    fn judge(&self, message: &PeerMessage<'_>) -> LimitVerdict {
        let PeerMessage { kind, opens_a_call, is_emergency, len, .. } = *message;
        let noted = (kind.label().to_string(), opens_a_call, is_emergency, len);
        self.0.lock().expect("notes").push(noted);
        LimitVerdict::Pass
    }
}

/// However its version is spelt, an answer is one, and is never refused.
#[test]
fn an_answer_is_known_for_one_as_the_parser_reads_it() {
    let (limited, a) = (Limited::by(Says(LimitVerdict::Refuse)), peer("a"));
    for version in ["SIP/2.0", "sip/2.0"] {
        let raw = Bytes::from(format!(
            "{version} 200 OK\r\nVia: SIP/2.0/TLS 192.0.2.1:5061;branch=z9hG4bK-1\r\n\
             From: <sip:a@a.example>;tag=1\r\nTo: <sip:b@b.example>;tag=2\r\n\
             Call-ID: answer\r\nCSeq: 1 INVITE\r\nContact: <sip:b@192.0.2.7>\r\n\
             Content-Length: 0\r\n\r\n"
        ));
        assert_eq!(limited.read(raw, Some(&a), 0), PreIngressAction::Accept, "{version}");
    }
}

/// Bytes no parser reads are a message like others to it: they cost as much.
#[test]
fn what_is_no_message_is_judged_too_and_dropped_past_the_limit() {
    let garbage = Bytes::from_static(b"INVITE nothing\r\n\r\n");
    let a = peer("a");
    let refusing = Limited::by(Says(LimitVerdict::Refuse));
    assert_eq!(refusing.read(garbage.clone(), Some(&a), 0), PreIngressAction::Drop);
    let closing = Limited::by(Says(LimitVerdict::Close));
    assert_eq!(closing.read(garbage, Some(&a), 0), PreIngressAction::Close);
    assert_eq!(closing.read(request("BYE", 1, "in-dialog"), Some(&a), 0), PreIngressAction::Close);
}

#[test]
fn the_limit_is_told_what_a_message_is() {
    let noted = Noted::default();
    let (limited, a) = (Limited::by(noted.clone()), peer("a"));
    let emergency = request("INVITE", 2, "Resource-Priority: esnet.0\r\n");
    let all = [
        request("INVITE", 1, ""),
        emergency,
        request("INVITE", 3, "in-dialog"),
        request("INFO", 4, "in-dialog"),
    ];
    let lens = all.clone().map(|raw| raw.len());
    for raw in all {
        limited.read(raw, Some(&a), 0);
    }
    let noted = noted.0.lock().expect("notes").clone();
    let told: Vec<_> =
        noted.iter().map(|(kind, opens, sos, _)| (kind.as_str(), *opens, *sos)).collect();
    assert_eq!(
        told,
        [
            ("INVITE", true, false),
            ("INVITE", true, true),
            ("INVITE", false, false),
            ("INFO", false, false)
        ]
    );
    assert_eq!(noted.iter().map(|one| one.3).collect::<Vec<_>>(), lens);
}
