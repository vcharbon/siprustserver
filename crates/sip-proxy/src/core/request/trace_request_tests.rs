//! Request-path trace tier: what a traced call's span records, and when it
//! closes (ADR-0026).
//!
//! Seams the per-packet emission alone cannot cover: a call that reaches
//! activation twice must record each datagram exactly once, a self-generated
//! final must show up as the `sip.out` it is, and the span must close at the ACK
//! that ends the call rather than at the 15-minute idle TTL — on that ACK and no
//! other, since the proxy relays a non-2xx INVITE final for transactions that
//! end while the call goes on (a rejected re-INVITE, an auth challenge).

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use observe::{activation_bucket, RateDraw, SampleAdmission};
use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};
use sip_net::{SendError, UdpEndpoint, UdpEndpointCounters, UdpPacket};

use super::Arrival;
use crate::addr::ProxyAddr;
use crate::core::{ProxyCore, ProxyCoreBuilder};
use crate::observability::metrics::Face;
use crate::registry::static_reg::StaticWorkerRegistry;
use crate::registry::WorkerRegistry;
use crate::self_gate::{AdmitDecision, ProxySelfGate};
use crate::strategies::forward_all::ForwardAllStrategy;
use crate::trace::ProxyTraces;
use crate::RoutingStrategy;

const UAC: &str = "10.0.0.1";
const W1: &str = "10.0.0.9";
const PROXY: &str = "192.0.2.250";

#[derive(Default)]
struct Sent(Mutex<Vec<Vec<u8>>>);

#[async_trait]
impl UdpEndpoint for Sent {
    async fn send_to(&self, buf: &[u8], _dst: std::net::SocketAddr) -> Result<(), SendError> {
        self.0.lock().expect("sent buffer").push(buf.to_vec());
        Ok(())
    }
    async fn recv(&self) -> Option<UdpPacket> {
        std::future::pending().await
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        None
    }
    fn local_addr(&self) -> std::net::SocketAddr {
        format!("{PROXY}:5060").parse().expect("fixture address")
    }
    fn queue_depth(&self) -> usize {
        0
    }
    fn arrival_age(&self, _: u64) -> std::time::Duration {
        std::time::Duration::ZERO
    }
    fn queue_max(&self) -> usize {
        0
    }
    fn counters(&self) -> UdpEndpointCounters {
        UdpEndpointCounters::default()
    }
}

/// Boxable handle over the shared `Arc<Sent>`: the builder takes ownership, the
/// test keeps the handle.
struct SentHandle(Arc<Sent>);

#[async_trait]
impl UdpEndpoint for SentHandle {
    async fn send_to(&self, buf: &[u8], dst: std::net::SocketAddr) -> Result<(), SendError> {
        self.0.send_to(buf, dst).await
    }
    async fn recv(&self) -> Option<UdpPacket> {
        self.0.recv().await
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.0.try_recv()
    }
    fn local_addr(&self) -> std::net::SocketAddr {
        self.0.local_addr()
    }
    fn queue_depth(&self) -> usize {
        self.0.queue_depth()
    }
    fn arrival_age(&self, arrival_ms: u64) -> std::time::Duration {
        self.0.arrival_age(arrival_ms)
    }
    fn queue_max(&self) -> usize {
        self.0.queue_max()
    }
    fn counters(&self) -> UdpEndpointCounters {
        self.0.counters()
    }
}

struct SheddingGate;

impl ProxySelfGate for SheddingGate {
    fn try_admit_external(&self) -> AdmitDecision {
        AdmitDecision::Reject { reason: crate::self_gate::ShedReason::IntakeAge }
    }
}

fn sample_everything() -> Arc<ProxyTraces> {
    Arc::new(ProxyTraces::new(
        SampleAdmission::new(true, 1.0, 200, RateDraw::seeded(1), activation_bucket(0)),
        false,
    ))
}

fn core_with(
    traces: Arc<ProxyTraces>,
    gate: Option<Arc<dyn ProxySelfGate>>,
) -> (ProxyCore, Arc<Sent>) {
    let ep = Arc::new(Sent::default());
    let strategy: Arc<dyn RoutingStrategy> =
        Arc::new(ForwardAllStrategy::new(ProxyAddr::new(W1, 5060)));
    let registry: Arc<dyn WorkerRegistry> = Arc::new(StaticWorkerRegistry::from_entries(vec![]));
    let mut builder = ProxyCoreBuilder::for_test(ProxyAddr::new(PROXY, 5060), strategy, registry)
        .clock(Clock::test_at(0))
        .traces(traces);
    if let Some(gate) = gate {
        builder = builder.self_gate(gate);
    }
    let core = builder.build(Box::new(SentHandle(ep.clone())));
    (core, ep)
}

fn invite(call_id: &str, branch: &str, cseq: u32) -> SipMessage {
    let raw = format!(
        "INVITE sip:bob@{W1}:5060 SIP/2.0\r\n\
Via: SIP/2.0/UDP {UAC}:5060;branch={branch};rport\r\n\
Max-Forwards: 70\r\n\
From: <sip:alice@{UAC}>;tag=alice1\r\n\
To: <sip:bob@example.com>\r\n\
Call-ID: {call_id}\r\n\
CSeq: {cseq} INVITE\r\n\
Contact: <sip:alice@{UAC}:5060>\r\n\
Content-Length: 0\r\n\r\n"
    );
    CustomParser::new().parse(raw.as_bytes()).expect("fixture INVITE")
}

/// An in-dialog request from the caller — the To-tag the callee gave the dialog
/// is on it. For an ACK to a non-2xx final `cseq` is the rejected INVITE's and
/// `branch` its top-Via branch (§17.1.1.3: same transaction).
fn in_dialog(method: &str, call_id: &str, branch: &str, cseq: u32) -> SipMessage {
    let raw = format!(
        "{method} sip:bob@{W1}:5060 SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\n\
Via: SIP/2.0/UDP {UAC}:5060;branch={branch};rport\r\n\
Max-Forwards: 70\r\n\
From: <sip:alice@{UAC}>;tag=alice1\r\n\
To: <sip:bob@example.com>;tag=bob1\r\n\
Call-ID: {call_id}\r\n\
CSeq: {cseq} {method}\r\n\
Content-Length: 0\r\n\r\n"
    );
    CustomParser::new().parse(raw.as_bytes()).expect("fixture in-dialog request")
}

fn response(
    call_id: &str,
    status: &str,
    proxy_branch: &str,
    uac_branch: &str,
    cseq: &str,
) -> sip_message::types::SipResponse {
    let raw = format!(
        "SIP/2.0 {status}\r\nContact: <sip:fixture@192.0.2.99>\r\n\
Via: SIP/2.0/UDP {PROXY}:5060;branch={proxy_branch}\r\n\
Via: SIP/2.0/UDP {UAC}:5060;branch={uac_branch}\r\n\
From: <sip:alice@{UAC}>;tag=alice1\r\n\
To: <sip:bob@example.com>;tag=bob1\r\n\
Call-ID: {call_id}\r\n\
CSeq: {cseq}\r\n\
Content-Length: 0\r\n\r\n"
    );
    let SipMessage::Response(resp) =
        CustomParser::new().parse(raw.as_bytes()).expect("fixture response")
    else {
        panic!("expected a response")
    };
    resp
}

fn src() -> std::net::SocketAddr {
    format!("{UAC}:5060").parse().expect("fixture address")
}

fn worker_src() -> std::net::SocketAddr {
    format!("{W1}:5060").parse().unwrap()
}

/// The proxy's outbound Via branch on the datagram it just forwarded — what the
/// downstream's response must echo for the relay to match.
fn forwarded_branch(sent: &Arc<Sent>) -> String {
    let wire = {
        let sent = sent.0.lock().expect("sent buffer");
        String::from_utf8_lossy(sent.last().expect("a forwarded datagram")).to_string()
    };
    wire.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("via:"))
        .and_then(|l| l.split("branch=").nth(1))
        .map(|b| b.split(&[';', ',', ' '][..]).next().unwrap_or_default().to_string())
        .expect("the forwarded request carries a proxy Via branch")
}

/// A call that reaches activation twice (the credentialed retry of a
/// challenged INVITE, or a retransmission whose memo was evicted) records each
/// datagram once: `activate` reports no success for a call that already has a
/// span, so the per-packet seam alone records the second INVITE. Up to the
/// retry the span holds four `sip.in` records: INVITE 1, its 407, the 407's
/// ACK and INVITE 2. The call ends at the ACK of the retry's rejection, which
/// closes the span.
#[tokio::test]
async fn a_call_that_reaches_activation_twice_records_each_datagram_once() {
    let (_guard, log) = observe_testkit::test_buffer();
    let traces = sample_everything();
    let (core, ep) = core_with(traces.clone(), None);
    const CALL_ID: &str = "dup@10.0.0.1";

    core.handle_request_from(invite(CALL_ID, "z9hG4bK-first", 1), src()).await;
    let challenged = forwarded_branch(&ep);
    let challenge = response(
        CALL_ID,
        "407 Proxy Authentication Required",
        &challenged,
        "z9hG4bK-first",
        "1 INVITE",
    );
    core.handle_response_from(challenge, worker_src()).await;
    core.handle_request_from(in_dialog("ACK", CALL_ID, "z9hG4bK-first", 1), src()).await;
    core.handle_request_from(invite(CALL_ID, "z9hG4bK-retry", 2), src()).await;
    let proxy_branch = forwarded_branch(&ep);

    assert_eq!(traces.active(), 1, "one root span per call, however many INVITEs it takes");
    let sip_in = log.matching("kind=sip.in");
    assert_eq!(
        sip_in.len(),
        4,
        "exactly one record per datagram: {:?}",
        sip_in.iter().map(|e| e.line()).collect::<Vec<_>>(),
    );
    let recorded = |start: &str, cseq: &str| {
        sip_in.iter().filter(|e| e.contains(start) && e.contains(cseq)).count()
    };
    assert_eq!(recorded("INVITE sip:", "CSeq: 1 INVITE"), 1, "the challenged INVITE");
    assert_eq!(recorded("407 Proxy Authentication", "CSeq: 1 INVITE"), 1, "its challenge");
    assert_eq!(recorded("ACK sip:", "CSeq: 1 ACK"), 1, "the challenge's ACK");
    assert_eq!(recorded("INVITE sip:", "CSeq: 2 INVITE"), 1, "the credentialed retry");

    core.handle_response_from(
        response(CALL_ID, "486 Busy Here", &proxy_branch, "z9hG4bK-retry", "2 INVITE"),
        worker_src(),
    )
    .await;
    core.handle_request_from(in_dialog("ACK", CALL_ID, "z9hG4bK-retry", 2), src()).await;
    assert_eq!(traces.active(), 0, "the relayed ACK of the rejection closes the span");
}

/// An INVITE refused because its handling panicked ends the span its routing opened. A copy of
/// one that was forwarded is not refused, and leaves the span of the call its worker has.
#[tokio::test]
async fn a_call_whose_handling_panicked_closes_its_span() {
    for (was_forwarded, active) in [(false, 0), (true, 1)] {
        let traces = sample_everything();
        let (core, _ep) = core_with(traces.clone(), None);
        let invite = invite("panicked@10.0.0.1", "z9hG4bK-panicked", 1);
        let SipMessage::Request(req) = invite.clone() else { panic!("a request") };
        if was_forwarded {
            core.handle_request_from(invite, src()).await;
        } else {
            core.activate_trace(&req, src(), 0);
        }
        assert_eq!(traces.active(), 1, "routing opened it");
        core.refuse_panicked(&req, Arrival::at(src(), Face::Internal)).await;
        assert_eq!(traces.active(), active, "forwarded: {was_forwarded}");
    }
}

/// A shed INVITE's 503 is synthesized by the proxy and reaches no downstream
/// hop, so the own-final seam alone records it: a traced shed shows the INVITE
/// arriving, the shed reason, and the 503 leaving.
#[tokio::test]
async fn a_shed_call_records_the_503_it_was_answered_with() {
    let (_guard, log) = observe_testkit::test_buffer();
    let traces = sample_everything();
    let (core, ep) = core_with(traces.clone(), Some(Arc::new(SheddingGate)));

    core.handle_request_from(invite("shed@10.0.0.1", "z9hG4bK-shed", 1), src()).await;

    assert!(
        log.matching("kind=sip.in").iter().any(|e| e.contains("INVITE sip:")),
        "the INVITE as it arrived",
    );
    assert!(
        log.matching("kind=route.shed").iter().any(|e| e.contains("proxy_overload_intake_age")),
        "the reason nothing was forwarded",
    );
    let out = log.matching("kind=sip.out");
    assert_eq!(out.len(), 1, "the synthesized final is the call's only datagram out");
    assert!(out[0].contains("503 Service Unavailable"), "with its status line");
    assert!(!out[0].contains("Retry-After:"), "the bare 503: no Retry-After");
    assert!(!out[0].contains("Reason:"), "the reason stays in the trace, off the wire");

    assert_eq!(ep.0.lock().expect("sent buffer").len(), 1, "nothing was forwarded downstream");
    assert_eq!(traces.active(), 0, "a refused initial INVITE closes the span at once");
    assert!(!traces.any_sampled());
}

/// A call rejected with a non-2xx final closes its span when the ACK relays,
/// the last fact this hop sees, not at the idle TTL: a span held longer keeps
/// its active-cap slot and the process-wide sampled flag, and every shard on
/// the map-lookup path. A cancelled call closes the same way, at its 487's ACK.
#[tokio::test]
async fn a_rejected_call_closes_its_span_when_the_ack_relays() {
    let traces = sample_everything();
    let (core, ep) = core_with(traces.clone(), None);
    const CALL_ID: &str = "reject@10.0.0.1";

    core.handle_request_from(invite(CALL_ID, "z9hG4bK-rej", 1), src()).await;
    assert_eq!(traces.active(), 1);
    let proxy_branch = forwarded_branch(&ep);

    core.handle_response_from(
        response(CALL_ID, "486 Busy Here", &proxy_branch, "z9hG4bK-rej", "1 INVITE"),
        worker_src(),
    )
    .await;
    assert_eq!(traces.active(), 1, "the call is not over until its ACK is on the wire");

    core.handle_request_from(in_dialog("ACK", CALL_ID, "z9hG4bK-rej", 1), src()).await;

    assert_eq!(traces.active(), 0, "the relayed ACK ends the rejected transaction at this hop");
    assert!(!traces.any_sampled(), "and the process-wide flag drops with the last span");
}

/// The ACK of a rejected re-INVITE leaves the live call its span: `activate`
/// runs only for a dialog-creating INVITE, so a span closed there never
/// reopens and the rest of the call, the BYE included, goes unrecorded
/// (ADR-0026 §2: one root span per call, closed at its terminal state).
#[tokio::test]
async fn a_rejected_re_invite_leaves_the_live_call_its_span() {
    let (_guard, log) = observe_testkit::test_buffer();
    let traces = sample_everything();
    let (core, ep) = core_with(traces.clone(), None);
    const CALL_ID: &str = "reinvite@10.0.0.1";

    core.handle_request_from(invite(CALL_ID, "z9hG4bK-setup", 1), src()).await;
    let setup = forwarded_branch(&ep);
    core.handle_response_from(
        response(CALL_ID, "200 OK", &setup, "z9hG4bK-setup", "1 INVITE"),
        worker_src(),
    )
    .await;
    core.handle_request_from(in_dialog("ACK", CALL_ID, "z9hG4bK-ack", 1), src()).await;

    core.handle_request_from(in_dialog("INVITE", CALL_ID, "z9hG4bK-hold", 2), src()).await;
    let hold = forwarded_branch(&ep);
    core.handle_response_from(
        response(CALL_ID, "488 Not Acceptable Here", &hold, "z9hG4bK-hold", "2 INVITE"),
        worker_src(),
    )
    .await;
    core.handle_request_from(in_dialog("ACK", CALL_ID, "z9hG4bK-hold", 2), src()).await;
    assert_eq!(traces.active(), 1, "a rejected re-INVITE ends a transaction, not the dialog");

    core.handle_request_from(in_dialog("BYE", CALL_ID, "z9hG4bK-bye", 3), src()).await;
    let bye = forwarded_branch(&ep);
    core.handle_response_from(
        response(CALL_ID, "200 OK", &bye, "z9hG4bK-bye", "3 BYE"),
        worker_src(),
    )
    .await;

    assert!(
        log.matching("kind=sip.in").iter().any(|e| e.contains("BYE sip:")),
        "the teardown is recorded, which is the whole point of keeping the span",
    );
    assert_eq!(traces.active(), 0, "and the BYE's final is what actually ends this call");
    assert!(!traces.any_sampled());
}

/// The ACK of an auth challenge keeps the span for the credentialed retry: a
/// closed span would send the retry to `activate` for a fresh draw, which at a
/// production rate refuses, and leave the answered call half-traced (ADR-0026
/// §3: sampling is monotonic).
#[tokio::test]
async fn an_auth_challenge_keeps_the_span_for_the_credentialed_retry() {
    let traces = sample_everything();
    let (core, ep) = core_with(traces.clone(), None);
    const CALL_ID: &str = "auth@10.0.0.1";

    core.handle_request_from(invite(CALL_ID, "z9hG4bK-chal", 1), src()).await;
    let challenged = forwarded_branch(&ep);
    let challenge = response(
        CALL_ID,
        "407 Proxy Authentication Required",
        &challenged,
        "z9hG4bK-chal",
        "1 INVITE",
    );
    core.handle_response_from(challenge, worker_src()).await;
    core.handle_request_from(in_dialog("ACK", CALL_ID, "z9hG4bK-chal", 1), src()).await;
    assert_eq!(
        traces.active(),
        1,
        "the caller answers a challenge with credentials, on the same call"
    );

    core.handle_request_from(invite(CALL_ID, "z9hG4bK-cred", 2), src()).await;
    let credentialed = forwarded_branch(&ep);
    core.handle_response_from(
        response(CALL_ID, "486 Busy Here", &credentialed, "z9hG4bK-cred", "2 INVITE"),
        worker_src(),
    )
    .await;
    core.handle_request_from(in_dialog("ACK", CALL_ID, "z9hG4bK-cred", 2), src()).await;

    assert_eq!(traces.active(), 0);
    assert!(!traces.any_sampled());
}
