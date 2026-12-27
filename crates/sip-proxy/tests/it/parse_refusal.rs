//! A request the parser refuses is answered `400 Invalid Request`, or `415
//! Unsupported Media Type` for a body coding it does not decode, or `505
//! Version Not Supported` for a SIP version other than 2.0, by the proxy's
//! stateless path when its Via / From / To / Call-ID / CSeq read (RFC 3261
//! §16.3): to its stamped top Via's response target, every copy answered
//! again, the ACK to the answer absorbed (the proxy is that INVITE's UAS) and
//! nothing forwarded. A response, an ACK and a request no response can echo are
//! dropped unanswered; the answers are capped by a token bucket, an answer it
//! refuses dropped and counted.

use crate::common::call_end::{ack_final, busy_at_callee};
use crate::common::retransmits::{timer_a_copies, TIMER_B};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sip_clock::Clock;
use sip_message::{CustomParser, HeaderName, SipMessage, SipParser, SipResponse};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_proxy::registry::static_reg::StaticWorkerRegistry;
use sip_proxy::registry::WorkerRegistry;
use sip_proxy::{ForwardAllStrategy, ProxyAddr, ProxyCoreBuilder, ProxyMetrics, RoutingStrategy};
use sip_txn::parse_refusal::PARSE_REFUSAL_BURST;
use sip_txn::IdGen;
use tokio::task::JoinHandle;
use tokio::time::Instant;

const PROXY: &str = "192.0.2.1:5060";
const CALLER: &str = "192.0.2.20:5060";
const WORKER: &str = "10.0.0.2:5070";
const FROM: &str = "<sip:alice@192.0.2.20>;tag=alice-tag";

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("an address")
}

struct Rig {
    task: JoinHandle<()>,
    net: SimulatedSignalingNetwork,
    metrics: Arc<ProxyMetrics>,
    caller: Box<dyn UdpEndpoint>,
    worker: Box<dyn UdpEndpoint>,
}

impl Rig {
    async fn new() -> Rig {
        let net = SimulatedSignalingNetwork::new(1);
        let bind = |at| net.bind_udp(BindUdpOpts::new(addr(at), 1024));
        let endpoint = bind(PROXY).await.expect("bind the proxy");
        let caller = bind(CALLER).await.expect("bind the caller");
        let worker = bind(WORKER).await.expect("bind the worker");
        let strategy: Arc<dyn RoutingStrategy> =
            Arc::new(ForwardAllStrategy::new(ProxyAddr::from(addr(WORKER))));
        let registry: Arc<dyn WorkerRegistry> =
            Arc::new(StaticWorkerRegistry::from_entries(vec![]));
        let metrics = Arc::new(ProxyMetrics::new());
        let core = ProxyCoreBuilder::new(
            ProxyAddr::from(addr(PROXY)),
            strategy,
            registry,
            Arc::new(IdGen::seeded(0x400)),
            sip_message::CustomParser::new(),
        )
        .clock(Clock::test_at(0))
        .metrics(metrics.clone())
        .build(endpoint);
        Rig { task: tokio::spawn(core.run()), net, metrics, caller, worker }
    }

    async fn bind(&self, at: &str) -> Box<dyn UdpEndpoint> {
        self.net.bind_udp(BindUdpOpts::new(addr(at), 1024)).await.expect("bind")
    }

    async fn send(&self, datagram: &[u8]) {
        self.caller.send_to(datagram, addr(PROXY)).await.expect("sent");
    }

    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    fn to_caller(&self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.caller.try_recv()).map(|p| p.raw.to_vec()).collect()
    }

    fn to_worker(&self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.worker.try_recv()).map(|p| p.raw.to_vec()).collect()
    }

    fn counters(&self) -> (u64, u64, u64) {
        let m = &self.metrics;
        (m.parse_errors(), m.parse_refusals_answered(), m.parse_refusals_capped())
    }

    /// `from` ACKs the proxy's `refusal` of the malformed `invite` (RFC 3261
    /// §17.1.1.3), its lines the INVITE's with a Max-Forwards that reads: the
    /// proxy absorbs it.
    async fn acked(&self, from: &dyn UdpEndpoint, invite: &[u8], refusal: &SipResponse) {
        Self::send_ack(from, invite, refusal).await;
        self.settle().await;
        assert!(self.to_worker().is_empty(), "the ACK to the proxy's own 400 ends here");
    }

    /// `from` sends its ACK of the proxy's `refusal` of the malformed
    /// `invite`, as [`Rig::acked`] does, without reading what follows.
    async fn send_ack(from: &dyn UdpEndpoint, invite: &[u8], refusal: &SipResponse) {
        let readable =
            String::from_utf8_lossy(invite).replace("Max-Forwards: abc", "Max-Forwards: 70");
        ack_final(addr(PROXY), from, readable.as_bytes(), refusal).await;
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An INVITE whose Max-Forwards breaks the grammar; its other lines read.
fn malformed_invite(branch: &str, from: &str) -> Vec<u8> {
    format!(
        "INVITE sip:bob@192.0.2.30 SIP/2.0\r\n\
         Via: SIP/2.0/UDP {CALLER};branch={branch}\r\n\
         Max-Forwards: abc\r\n\
         From: {from}\r\n\
         To: <sip:bob@192.0.2.30>\r\n\
         Call-ID: refused@192.0.2.20\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@{CALLER}>\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn ack(branch: &str, to_tag: &str, max_forwards: &str) -> Vec<u8> {
    format!(
        "ACK sip:bob@192.0.2.30 SIP/2.0\r\n\
         Via: SIP/2.0/UDP {CALLER};branch={branch}\r\n\
         Max-Forwards: {max_forwards}\r\n\
         From: {FROM}\r\n\
         To: <sip:bob@192.0.2.30>;tag={to_tag}\r\n\
         Call-ID: refused@192.0.2.20\r\n\
         CSeq: 1 ACK\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn response(raw: &[u8]) -> SipResponse {
    match CustomParser::new().parse(raw) {
        Ok(SipMessage::Response(r)) => r,
        other => panic!("a response: {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn a_malformed_invite_is_answered_400_each_copy_and_its_ack_is_absorbed() {
    let rig = Rig::new().await;
    let invite = malformed_invite("z9hG4bK-bad-1", FROM);

    let mut tags = Vec::new();
    for copy in 1..=2 {
        rig.send(&invite).await;
        rig.settle().await;
        let sent = rig.to_caller();
        assert_eq!(sent.len(), 1, "copy {copy} draws one answer");
        let resp = response(&sent[0]);
        assert_eq!((resp.status(), resp.reason()), (400, "Invalid Request"));
        assert_eq!(resp.top_via().branch(), Some("z9hG4bK-bad-1"));
        let warning: Vec<_> = resp.raw_text(HeaderName::Warning).collect();
        assert_eq!(warning.len(), 1, "one Warning");
        assert!(
            warning[0].as_str().starts_with("399 192.0.2.1:5060 \"Invalid Max-Forwards"),
            "{}",
            warning[0].as_str()
        );
        tags.push(resp.to().tag().expect("a To-tag").to_string());
        assert!(rig.to_worker().is_empty(), "copy {copy} is not forwarded");
    }
    assert_eq!(tags[0], tags[1], "every copy draws the same To-tag (§8.2.6.2)");

    rig.send(&ack("z9hG4bK-bad-1", &tags[0], "70")).await;
    rig.settle().await;
    assert!(rig.to_caller().is_empty(), "the ACK draws nothing");
    assert!(rig.to_worker().is_empty(), "the ACK to the proxy's own 400 ends here");
    assert_eq!(rig.counters(), (0, 2, 0));
}

/// `request` with its request line's version `version`.
fn of_version(request: &[u8], version: &str) -> Vec<u8> {
    let text = std::str::from_utf8(request).expect("text");
    text.replacen(" SIP/2.0\r\n", &format!(" {version}\r\n"), 1).into_bytes()
}

/// An INVITE, or the OPTIONS of its lines, that reads.
fn readable(method: &str, branch: &str) -> Vec<u8> {
    let invite = String::from_utf8(malformed_invite(branch, FROM)).expect("text");
    invite.replace("Max-Forwards: abc", "Max-Forwards: 70").replace("INVITE", method).into_bytes()
}

/// RFC 3261 §21.5.6: a request of another SIP version draws `505`, stated in
/// SIP/2.0, every copy again under one To-tag, and is not forwarded; the ACK
/// of an INVITE's draws nothing, in either version.
#[tokio::test(start_paused = true)]
async fn another_sip_version_is_answered_505_each_copy_and_its_ack_is_absorbed() {
    let rig = Rig::new().await;
    for method in ["INVITE", "OPTIONS"] {
        let branch = format!("z9hG4bK-version-{method}");
        let request = of_version(&readable(method, &branch), "SIP/7.0");
        let mut tags = Vec::new();
        for copy in 1..=2 {
            rig.send(&request).await;
            rig.settle().await;
            let sent = rig.to_caller();
            assert_eq!(sent.len(), 1, "copy {copy} of the {method} draws one answer");
            assert!(sent[0].starts_with(b"SIP/2.0 505 Version Not Supported\r\n"));
            let resp = response(&sent[0]);
            assert_eq!(resp.top_via().branch(), Some(branch.as_str()));
            tags.push(resp.to().tag().expect("a To-tag").to_string());
            assert!(rig.to_worker().is_empty(), "the {method} is not forwarded");
        }
        assert_eq!(tags[0], tags[1], "every copy draws the same To-tag (§8.2.6.2)");
        if method == "INVITE" {
            let ack = ack(&branch, &tags[0], "70");
            rig.send(&of_version(&ack, "SIP/7.0")).await;
            rig.send(&ack).await;
            rig.settle().await;
            assert!(rig.to_caller().is_empty(), "the ACK draws nothing");
            assert!(rig.to_worker().is_empty(), "the ACK to the proxy's own 505 ends here");
        }
    }
    assert_eq!(rig.counters(), (1, 4, 0), "the ACK of another version alone is dropped unread");
}

/// A version off `SIP/<digits>.<digits>` is a request line that does not
/// read: dropped unanswered.
#[tokio::test(start_paused = true)]
async fn a_version_off_its_grammar_draws_nothing() {
    let rig = Rig::new().await;
    for (sent, version) in (1..).zip(["SIP/x.0", "SIP/7"]) {
        rig.send(&of_version(&readable("OPTIONS", "z9hG4bK-no-version"), version)).await;
        rig.settle().await;
        assert!(rig.to_caller().is_empty(), "{version} draws no answer");
        assert!(rig.to_worker().is_empty(), "{version} is not forwarded");
        assert_eq!(rig.counters(), (sent, 0, 0));
    }
}

/// An INVITE offering a session description under `content_encoding`; its
/// other lines read.
fn coded_offer(content_encoding: &str) -> Vec<u8> {
    let sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
               m=audio 49170 RTP/AVP 0\r\n";
    format!(
        "INVITE sip:bob@192.0.2.30 SIP/2.0\r\n\
         Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK-coded-1\r\n\
         Max-Forwards: 70\r\n\
         From: {FROM}\r\n\
         To: <sip:bob@192.0.2.30>\r\n\
         Call-ID: coded@192.0.2.20\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@{CALLER}>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Encoding: {content_encoding}\r\n\
         Content-Length: {}\r\n\r\n{sdp}",
        sdp.len()
    )
    .into_bytes()
}

/// RFC 3261 §8.2.3: a session description under a content coding the proxy
/// does not decode draws `415 Unsupported Media Type` listing the one it
/// reads, `Accept-Encoding: identity`; nothing is forwarded and the ACK is
/// absorbed.
#[tokio::test(start_paused = true)]
async fn a_coded_offer_is_answered_415_listing_identity_and_its_ack_is_absorbed() {
    let rig = Rig::new().await;
    rig.send(&coded_offer("gzip")).await;
    rig.settle().await;
    let [answer] = rig.to_caller().try_into().expect("one answer");
    let refusal = response(&answer);
    assert_eq!((refusal.status(), refusal.reason()), (415, "Unsupported Media Type"));
    let accepted: Vec<_> = refusal.raw_text(HeaderName::AcceptEncoding).collect();
    assert_eq!(accepted.len(), 1, "one Accept-Encoding");
    assert_eq!(accepted[0].as_str(), "identity");
    assert_eq!(refusal.top_via().branch(), Some("z9hG4bK-coded-1"));
    assert!(rig.to_worker().is_empty(), "the INVITE is not forwarded");
    assert_eq!(rig.counters(), (0, 1, 0));
    ack_final(addr(PROXY), &*rig.caller, &coded_offer("identity"), &refusal).await;
    rig.settle().await;
    assert!(rig.to_caller().is_empty(), "the ACK draws nothing");
    assert!(rig.to_worker().is_empty(), "the ACK to the proxy's own 415 ends here");
}

/// A body's disposition is its user agent's to judge (RFC 3261 §8.2.3,
/// §16.3): the proxy forwards an INVITE requiring a session description under
/// one no element knows, the body and the lines describing it as they came.
#[tokio::test(start_paused = true)]
async fn an_offer_of_an_unknown_disposition_is_forwarded_as_it_came() {
    let rig = Rig::new().await;
    let disposition = "Content-Disposition: x-none;handling=required\r\n";
    let offer = String::from_utf8(coded_offer("identity")).expect("text");
    let offer = offer.replace("Content-Encoding: identity\r\n", disposition);
    rig.send(offer.as_bytes()).await;
    rig.settle().await;
    let forwarded = rig.to_worker();
    assert_eq!(forwarded.len(), 1, "the INVITE is forwarded");
    assert!(rig.to_caller().iter().all(|raw| response(raw).status() < 200), "no final of its own");
    assert_eq!(rig.counters(), (0, 0, 0));
    let text = String::from_utf8(forwarded[0].clone()).expect("text");
    let (_, body) = offer.split_once("\r\n\r\n").expect("a body");
    assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
    assert!(
        text.contains(&format!("\r\nContent-Type: application/sdp\r\n{disposition}")),
        "{text}"
    );
    busy_at_callee(addr(PROXY), &*rig.caller, offer.as_bytes(), &*rig.worker, &forwarded[0]).await;
}

#[tokio::test(start_paused = true)]
async fn a_malformed_ack_is_dropped_unanswered() {
    let rig = Rig::new().await;
    rig.send(&ack("z9hG4bK-bad-ack", "bob-tag", "abc")).await;
    rig.settle().await;
    assert!(rig.to_caller().is_empty(), "an ACK is never answered");
    assert!(rig.to_worker().is_empty());
    assert_eq!(rig.counters(), (1, 0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_malformed_response_is_dropped_unanswered() {
    let rig = Rig::new().await;
    let resp = format!(
        "SIP/2.0 486 Busy Here\r\n\
         Via: SIP/2.0/UDP {PROXY};branch=z9hG4bK-out\r\n\
         Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK-up\r\n\
         From: {FROM}\r\n\
         To: <sip:bob@192.0.2.30>;tag=bob-tag\r\n\
         Call-ID: resp@192.0.2.20\r\n\
         CSeq: 1 INVITE\r\n\
         Expires: x\r\n\
         Content-Length: 0\r\n\r\n"
    );
    rig.send(resp.as_bytes()).await;
    rig.settle().await;
    assert!(rig.to_caller().is_empty(), "a response is never answered");
    assert_eq!(rig.counters(), (1, 0, 0));
}

/// The first send and every copy the caller's Timer A sends (RFC 3261
/// §17.1.1.2) are dropped unanswered and counted; the caller's transaction
/// ends at Timer B with nothing heard.
#[tokio::test(start_paused = true)]
async fn a_request_with_a_malformed_from_is_dropped_unanswered() {
    let rig = Rig::new().await;
    let invite = malformed_invite("z9hG4bK-bad-from", "<sip:alice@192.0.2.20>junk;tag=a");
    let sent_at = Instant::now();
    let sends = std::iter::once(Duration::ZERO).chain(timer_a_copies());
    for (sent, at) in (1..).zip(sends) {
        tokio::time::sleep_until(sent_at + at).await;
        rig.send(&invite).await;
        rig.settle().await;
        assert!(rig.to_caller().is_empty(), "no From to echo: send {sent} draws no answer");
        assert!(rig.to_worker().is_empty(), "send {sent} is not forwarded");
        assert_eq!(rig.counters(), (sent, 0, 0));
    }
    assert_eq!(rig.metrics.parse_errors(), 7, "the first send and its six Timer A copies");

    tokio::time::sleep_until(sent_at + TIMER_B).await;
    assert!(rig.to_caller().is_empty(), "nothing reaches the caller by Timer B");
    assert!(rig.to_worker().is_empty(), "nothing reaches the worker by Timer B");
}

/// The burst's 400s are each ACKed. The INVITE past the burst is dropped; its
/// first Timer A copy (RFC 3261 §17.1.1.2), T1 later, meets a refilled bucket
/// and draws the 400 the caller ACKs.
#[tokio::test(start_paused = true)]
async fn past_the_burst_a_refusal_is_dropped_and_counted() {
    let rig = Rig::new().await;
    let burst = usize::try_from(PARSE_REFUSAL_BURST).expect("a count");
    let sent_at = Instant::now();
    for i in 0..=burst {
        rig.send(&malformed_invite(&format!("z9hG4bK-flood-{i}"), FROM)).await;
    }
    rig.settle().await;
    let answered = rig.to_caller();
    assert_eq!(answered.len(), burst, "the burst is answered, the one past it is not");
    assert_eq!(rig.counters(), (0, u64::from(PARSE_REFUSAL_BURST), 1));
    for raw in &answered {
        let refusal = response(raw);
        let branch = refusal.top_via().branch().expect("the INVITE's branch").to_string();
        Rig::send_ack(&*rig.caller, &malformed_invite(&branch, FROM), &refusal).await;
    }
    rig.settle().await;
    assert!(rig.to_worker().is_empty(), "the ACKs to the proxy's own 400s end here");
    assert!(rig.to_caller().is_empty(), "the ACKs draw nothing");

    let past = malformed_invite(&format!("z9hG4bK-flood-{burst}"), FROM);
    tokio::time::sleep_until(sent_at + timer_a_copies()[0]).await;
    rig.send(&past).await;
    rig.settle().await;
    let [copy_answer] = rig.to_caller().try_into().expect("the copy draws one answer");
    let refusal = response(&copy_answer);
    assert_eq!(refusal.status(), 400, "the copy meets a refilled bucket");
    assert_eq!(rig.counters(), (0, u64::from(PARSE_REFUSAL_BURST) + 1, 1));
    rig.acked(&*rig.caller, &past, &refusal).await;
}

/// The ordinary counterpart: a well-formed INVITE is forwarded, draws no
/// 400 and moves no refusal counter. The worker refuses it and the caller
/// ACKs.
#[tokio::test(start_paused = true)]
async fn well_formed_traffic_draws_no_400() {
    let rig = Rig::new().await;
    let invite = String::from_utf8(malformed_invite("z9hG4bK-good", FROM))
        .expect("text")
        .replace("Max-Forwards: abc", "Max-Forwards: 70");
    rig.send(invite.as_bytes()).await;
    rig.settle().await;
    let forwarded = rig.to_worker();
    assert_eq!(forwarded.len(), 1, "forwarded");
    assert!(
        rig.to_caller().iter().all(|raw| response(raw).status() != 400),
        "no 400 to a well-formed request"
    );
    assert_eq!(rig.counters(), (0, 0, 0));
    busy_at_callee(addr(PROXY), &*rig.caller, invite.as_bytes(), &*rig.worker, &forwarded[0]).await;
}

/// The peer's own sender socket, on another port than the sent-by the Rig's
/// caller listens on, and a socket at a `maddr` it writes.
const SENDER: &str = "192.0.2.20:40000";
const MADDR: &str = "192.0.2.99:5060";
/// A sent-by on another host than the source, at the caller's port.
const ELSEWHERE: &str = "198.51.100.7:5060";

/// `malformed_invite` with `via_tail` after the branch of its top Via.
fn malformed_invite_via(branch: &str, via_tail: &str) -> Vec<u8> {
    let plain = String::from_utf8(malformed_invite(branch, FROM)).expect("text");
    plain
        .replacen(&format!(";branch={branch}"), &format!(";branch={branch}{via_tail}"), 1)
        .into_bytes()
}

/// RFC 3261 §18.2.2: `received` at the sent-by port, not the source port.
#[tokio::test(start_paused = true)]
async fn without_rport_the_400_reaches_the_sent_by_port() {
    let rig = Rig::new().await;
    let sender = rig.bind(SENDER).await;
    let invite = malformed_invite_via("z9hG4bK-no-rport", "");
    sender.send_to(&invite, addr(PROXY)).await.expect("sent");
    rig.settle().await;

    let sent = rig.to_caller();
    assert_eq!(sent.len(), 1, "the 400 reaches the sent-by port");
    let refusal = response(&sent[0]);
    assert_eq!(refusal.status(), 400);
    assert!(sender.try_recv().is_none(), "nothing reaches the source port");
    rig.acked(&*sender, &invite, &refusal).await;
}

/// RFC 3581 §4: a requested `rport` is the source port.
#[tokio::test(start_paused = true)]
async fn with_rport_the_400_reaches_the_source_port() {
    let rig = Rig::new().await;
    let sender = rig.bind(SENDER).await;
    let invite = malformed_invite_via("z9hG4bK-rport", ";rport");
    sender.send_to(&invite, addr(PROXY)).await.expect("sent");
    rig.settle().await;

    let packet = sender.try_recv().expect("the 400 reaches the source port");
    let refusal = response(&packet.raw);
    assert_eq!(refusal.status(), 400);
    assert!(rig.to_caller().is_empty(), "nothing reaches the sent-by port");
    rig.acked(&*sender, &invite, &refusal).await;
}

/// A Via's `maddr` chooses no destination (ADR-0001), with no `rport`: `received`
/// at the sent-by port, and nothing reaches the sent-by host, the address the
/// sender wrote, or the source port.
#[tokio::test(start_paused = true)]
async fn a_via_maddr_draws_nothing_and_the_400_reaches_received_at_the_sent_by_port() {
    let rig = Rig::new().await;
    let sender = rig.bind(SENDER).await;
    let aimed = rig.bind(MADDR).await;
    let named = rig.bind(ELSEWHERE).await;
    let invite = String::from_utf8(malformed_invite_via("z9hG4bK-maddr", ";maddr=192.0.2.99"))
        .expect("text")
        .replacen(CALLER, ELSEWHERE, 1);
    sender.send_to(invite.as_bytes(), addr(PROXY)).await.expect("sent");
    rig.settle().await;

    let sent = rig.to_caller();
    assert_eq!(sent.len(), 1, "the 400 reaches `received` at the sent-by port");
    let refusal = response(&sent[0]);
    assert_eq!(refusal.status(), 400);
    assert_eq!(refusal.top_via().received(), Some("192.0.2.20"));
    assert!(aimed.try_recv().is_none(), "nothing reaches the maddr");
    assert!(named.try_recv().is_none(), "nothing reaches the sent-by host");
    assert!(sender.try_recv().is_none(), "nothing reaches the source port");
    rig.acked(&*sender, invite.as_bytes(), &refusal).await;
}
