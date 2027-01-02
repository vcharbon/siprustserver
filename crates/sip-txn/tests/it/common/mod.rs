//! Shared scaffolding for the transaction-layer tests: a simulated-fabric
//! stack (b2bua endpoint under test + a peer endpoint to inject from) and a
//! couple of raw-message builders, wired on the simulated `SignalingNetwork`.
//!
//! ## Time idiom — one and only one
//!
//! Every test runs under `#[tokio::test(start_paused = true)]`. The single way
//! these tests move time is to **await**: `tokio::time::sleep(d).await` (or
//! `events.recv().await` / `peer.recv().await`). While the test task is parked,
//! tokio's paused-clock **auto-advance** fast-forwards the clock to the next
//! pending deadline — running the owner's retransmit/timeout/cleanup timers and
//! the simulated fabric's transit sleeps, in order, instantly — and only wakes
//! the test once everything due before `d` has run to quiescence. So a 32 s
//! Timer B test costs ~no wall-clock and needs no manual stepping.
//!
//! There is deliberately **no** `advance`/`pump`/`settle` helper here: a single
//! big `tokio::time::advance` skips timers registered mid-advance (a foot-gun),
//! and a busy `yield_now` loop never lets the runtime go idle (so auto-advance
//! never triggers). Await, then read state with the `drain_*` helpers below.
//! (`sip_clock::testkit::advance_settled` is this idiom under one name, the
//! one `Harness::advance` runs.)

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::header::{HeaderName, SentBy};
use sip_message::{CustomParser, SipMessage, SipParser, SipRequest};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::{IdGen, ServerTxnKey, TransactionConfig, TransactionEvent, TransactionLayer};

pub const B2BUA: &str = "127.0.0.1:5070";
pub const PEER: &str = "10.0.0.1:5555";

pub fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// The layer's defaults, identifiers drawn deterministically, under a TU that
/// releases no 100: an INVITE's 100 leaves on the layer's next turn, as at a
/// bound of zero. The bound itself is `first_provisional`'s.
pub fn config() -> TransactionConfig {
    TransactionConfig {
        trying_bound_ms: 0,
        ..TransactionConfig::new(Arc::new(IdGen::seeded(0xC0FFEE)))
    }
}

/// A bound transaction layer over the simulated fabric, plus a peer endpoint
/// for injecting wire bytes at it.
pub struct Stack {
    pub txn: TransactionLayer,
    pub events: sip_txn::TransactionEvents,
    pub peer: Box<dyn UdpEndpoint>,
    pub net: SimulatedSignalingNetwork,
}

impl Stack {
    /// The layer under `config` and the party at `at`, both on connections.
    pub async fn over_connections(at: &str, config: TransactionConfig) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let listen =
            |at: &str| sip_net::BindStreamOpts::new(sip_net::BindUdpOpts::new(addr(at), 1_024));
        let layer = net.bind_stream(listen(B2BUA)).await.expect("binds");
        let (txn, events) = TransactionLayer::spawn(layer, Arc::new(CustomParser::new()), config);
        let peer = net.bind_stream(listen(at)).await.expect("binds");
        Self { txn, events, peer, net }
    }

    /// `transit_ms` = simulated per-hop delay; `udp_queue_max` sizes the event
    /// queue (`max(64, ×4)`); `b2bua_queue` sizes the b2bua recv queue.
    pub async fn build(transit_ms: u64, udp_queue_max: usize, b2bua_queue: usize) -> Stack {
        Self::build_with_config(
            transit_ms,
            b2bua_queue,
            TransactionConfig { udp_queue_max, ..config() },
        )
        .await
    }

    /// [`build`](Self::build) with an explicit [`TransactionConfig`] — the seam
    /// for exercising non-default tunables (e.g. `invite_initial_timeout_ms`).
    pub async fn build_with_config(
        transit_ms: u64,
        b2bua_queue: usize,
        config: TransactionConfig,
    ) -> Stack {
        Self::build_reading(transit_ms, b2bua_queue, config, CustomParser::new()).await
    }

    /// [`build_with_config`](Self::build_with_config) reading the wire with `parser`.
    pub async fn build_reading(
        transit_ms: u64,
        b2bua_queue: usize,
        config: TransactionConfig,
        parser: CustomParser,
    ) -> Stack {
        Self::build_on(transit_ms, b2bua_queue, config, (parser, None)).await
    }

    /// [`build_with_config`](Self::build_with_config), its one home
    /// advertised as `advertised`.
    pub async fn build_advertised(
        transit_ms: u64,
        b2bua_queue: usize,
        config: TransactionConfig,
        advertised: &str,
    ) -> Stack {
        let reading = (CustomParser::new(), Some(advertised.to_string()));
        Self::build_on(transit_ms, b2bua_queue, config, reading).await
    }

    async fn build_on(
        transit_ms: u64,
        b2bua_queue: usize,
        config: TransactionConfig,
        (parser, advertised): (CustomParser, Option<String>),
    ) -> Stack {
        let net = SimulatedSignalingNetwork::new(transit_ms);
        let b2bua_ep =
            net.bind_udp(BindUdpOpts::new(addr(B2BUA), b2bua_queue)).await.expect("bind b2bua");
        let peer = net.bind_udp(BindUdpOpts::new(addr(PEER), 1024)).await.expect("bind peer");

        let parser = Arc::new(parser);
        // Deterministic ids (the `build` default seeds 0xC0FFEE) so any
        // tag/branch fabrication is stable.
        let home = sip_txn::Home { endpoint: b2bua_ep, advertised, peers_over: None, realm: None };
        let (txn, events) = TransactionLayer::spawn_on(home, parser, config);

        Stack { txn, events, peer, net }
    }

    /// Inject raw bytes from the peer toward the b2bua port.
    pub async fn inject(&self, raw: &[u8]) {
        self.peer.send_to(raw, addr(B2BUA)).await.expect("inject");
    }

    /// Drain whatever events are currently buffered (non-blocking).
    pub fn drain_events(&mut self) -> Vec<TransactionEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.events.try_recv() {
            out.push(ev);
        }
        out
    }

    /// Drain + parse everything the peer endpoint has received from the b2bua
    /// (the outbound side: 100/200/487 responses, retransmitted requests,
    /// auto-ACKs). Non-blocking — call after [`elapse_ms`].
    pub fn drain_peer(&self) -> Vec<SipMessage> {
        let mut out = Vec::new();
        while let Some(p) = self.peer.try_recv() {
            if let Ok(m) = CustomParser::new().parse(&p.raw) {
                out.push(m);
            }
        }
        out
    }
}

/// Sugar for the one time idiom: park the test for `ms` of virtual time, which
/// (under `start_paused`) auto-advances through every timer + transit sleep due
/// before then, leaving the owner quiesced. Read state afterwards with `drain_*`.
pub async fn elapse_ms(ms: u64) {
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
}

pub fn parse_request(raw: &str) -> SipRequest {
    let bytes = raw.replace('\n', "\r\n");
    match CustomParser::new().parse(bytes.as_bytes()).expect("parse request") {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => panic!("expected request"),
    }
}

/// A request read off its wire bytes.
pub fn request_of(raw: &[u8]) -> SipRequest {
    match CustomParser::new().parse(raw).expect("parse request") {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => panic!("expected a request"),
    }
}

/// The server transaction a request's wire bytes name (RFC 3261 §17.2.3).
pub fn key_of(raw: &[u8]) -> ServerTxnKey {
    ServerTxnKey::of(&request_of(raw)).expect("the request carries a branch")
}

/// The sent-by of every [`inbound_request`]'s top Via.
pub fn peer_sent_by() -> SentBy {
    SentBy::of(request_of(&inbound_request("OPTIONS", "z9hG4bK-peer", "peer@u", None)).top_via())
}

pub fn parse_response(raw: &[u8]) -> sip_message::SipResponse {
    match CustomParser::new().parse(raw).expect("parse response") {
        SipMessage::Response(r) => r,
        SipMessage::Request(_) => panic!("expected response"),
    }
}

/// Count requests of `method` / responses of `status` in a drained batch.
pub fn count_requests(msgs: &[SipMessage], method: &str) -> usize {
    msgs.iter().filter(|m| matches!(m, SipMessage::Request(r) if r.method() == method)).count()
}
/// The top-Via branch of the first `method` request in `msgs`.
pub fn request_branch(msgs: &[SipMessage], method: &str) -> Option<String> {
    msgs.iter().find_map(|m| match m {
        SipMessage::Request(r) if r.method() == method => r.top_via().branch().map(str::to_string),
        _ => None,
    })
}
pub fn count_responses(msgs: &[SipMessage], status: u16) -> usize {
    msgs.iter().filter(|m| matches!(m, SipMessage::Response(r) if r.status() == status)).count()
}

/// An inbound request *from the peer toward the b2bua*. Fixed From-tag
/// `caller-tag` so an INVITE and a follow-up CANCEL/ACK share dialog identity.
pub fn inbound_request(method: &str, branch: &str, call_id: &str, to_tag: Option<&str>) -> Vec<u8> {
    let to = match to_tag {
        Some(t) => format!("<sip:b2bua@127.0.0.1:5070>;tag={t}"),
        None => "<sip:b2bua@127.0.0.1:5070>".to_string(),
    };
    format!(
        "{method} sip:b2bua@127.0.0.1:5070 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.1:5555;branch={branch}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:caller@10.0.0.1:5555>;tag=caller-tag\r\n\
         To: {to}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 {method}\r\n\
         Contact: <sip:caller@10.0.0.1:5555>\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// An INVITE stating `Timestamp: 54.25`, in a dialog when `to_tag` names it.
pub fn stamped_invite(call_id: &str, to_tag: Option<&str>) -> Vec<u8> {
    String::from_utf8(inbound_request("INVITE", &format!("z9hG4bK-{call_id}"), call_id, to_tag))
        .expect("utf-8")
        .replace("Content-Length: 0", "Timestamp: 54.25\r\nContent-Length: 0")
        .into_bytes()
}

/// The `Timestamp` of each 100 `peer` has received.
pub fn trying_timestamps(peer: &dyn UdpEndpoint) -> Vec<String> {
    std::iter::from_fn(|| peer.try_recv())
        .filter_map(|p| match CustomParser::new().parse(&p.raw) {
            Ok(SipMessage::Response(r)) if r.status() == 100 => {
                Some(r.raw(HeaderName::Timestamp).collect::<Vec<_>>().join(","))
            }
            _ => None,
        })
        .collect()
}

/// The key a test layer's keepalive lane verifies probes with.
pub fn probe_key() -> sip_ids::SigningKey {
    sip_ids::SigningKey::new(&[0x7e; 32]).expect("a 32-byte key")
}

/// An out-of-dialog OPTIONS signed under [`probe_key`] over `call_id`: a
/// liveness probe.
pub fn signed_probe(branch: &str, call_id: &str) -> Vec<u8> {
    let raw = String::from_utf8(inbound_request("OPTIONS", branch, call_id, None))
        .expect("utf-8 request");
    let signature = sip_txn::probe_signature_value(&probe_key(), call_id);
    let (head, tail) = raw.split_once("Content-Length").expect("a Content-Length line");
    format!(
        "{head}{}: {signature}\r\nContent-Length{tail}",
        sip_message::probe_signature::X_PROBE_SIGNATURE
    )
    .into_bytes()
}

/// INVITE / BYE outbound request with the given Via branch (handles test).
pub fn outbound_request(method: &str, branch: &str) -> SipRequest {
    let to = if method == "BYE" {
        "<sip:bob@192.0.2.20:5060>;tag=remote-bob"
    } else {
        "<sip:bob@192.0.2.20:5060>"
    };
    parse_request(&format!(
        "{method} sip:bob@192.0.2.20:5060 SIP/2.0\n\
         Via: SIP/2.0/UDP 127.0.0.1:15070;branch={branch}\n\
         Max-Forwards: 70\n\
         From: <sip:b2bua@127.0.0.1:15070>;tag=b2bua-tag\n\
         To: {to}\n\
         Call-ID: handle-shape-test\n\
         CSeq: 1 {method}\n\
         Contact: <sip:b2bua@127.0.0.1:15070>\n\
         Content-Length: 0\n\n"
    ))
}

/// An in-dialog re-INVITE (carries a To-tag) — keeps the 32 s Timer B, unlike an
/// out-of-dialog initial INVITE which gets the long no-answer-window backstop.
pub fn outbound_reinvite(branch: &str) -> SipRequest {
    parse_request(&format!(
        "INVITE sip:bob@192.0.2.20:5060 SIP/2.0\n\
         Via: SIP/2.0/UDP 127.0.0.1:15070;branch={branch}\n\
         Max-Forwards: 70\n\
         From: <sip:b2bua@127.0.0.1:15070>;tag=b2bua-tag\n\
         To: <sip:bob@192.0.2.20:5060>;tag=remote-bob\n\
         Call-ID: reinvite-test\n\
         CSeq: 2 INVITE\n\
         Contact: <sip:b2bua@127.0.0.1:15070>\n\
         Content-Length: 0\n\n"
    ))
}

/// The call incarnation mark [`invite_with_cr_lg`] stamps on its Via (`ci`).
pub const INCARNATION_MARK: &str = "k3x9";

/// INVITE carrying Via `cr`/`lg` custom params (cancel-on-evict test).
pub fn invite_with_cr_lg(call_ref: &str, call_id: &str, branch: &str, leg_id: &str) -> SipRequest {
    // The Via parameter carries the call ref encoded as a token, as the stack's
    // own Via does.
    let call_ref = sip_message::param_codec::encode_param(call_ref);
    parse_request(&format!(
        "INVITE sip:bob@192.0.2.20:5060 SIP/2.0\n\
         Via: SIP/2.0/UDP 127.0.0.1:15071;branch={branch};cr={call_ref};lg={leg_id};ci={INCARNATION_MARK}\n\
         Max-Forwards: 70\n\
         From: <sip:b2bua@127.0.0.1:15071>;tag=b2bua-{leg_id}\n\
         To: <sip:bob@192.0.2.20:5060>\n\
         Call-ID: {call_id}\n\
         CSeq: 1 INVITE\n\
         Contact: <sip:b2bua@127.0.0.1:15071>\n\
         Content-Length: 0\n\n"
    ))
}

/// A response from the peer toward the b2bua (absorb / bounded-queue tests).
/// Its Contact is the peer, so the in-dialog requests a 2xx draws reach it.
pub fn response_bytes(
    status: u16,
    reason: &str,
    cseq_method: &str,
    branch: &str,
    call_id: &str,
    with_to_tag: bool,
) -> Vec<u8> {
    let to = if with_to_tag {
        "<sip:peer@10.0.0.1:5555>;tag=peer-tag"
    } else {
        "<sip:peer@10.0.0.1:5555>"
    };
    format!(
        "SIP/2.0 {status} {reason}\r\n\
         Via: SIP/2.0/UDP 10.0.0.1:5555;branch={branch}\r\n\
         From: <sip:b2bua@127.0.0.1:5070>;tag=b2bua-tag\r\n\
         To: {to}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 {cseq_method}\r\n\
         Contact: <sip:peer@{PEER}>\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// What an `on_bound` report named, each time: the transaction's call, Call-ID
/// and From-tag.
pub type Told =
    std::sync::Arc<std::sync::Mutex<Vec<(Option<String>, Option<String>, Option<String>)>>>;

/// An `on_bound` report that keeps what it is told in `told`.
pub fn telling(told: &Told) -> sip_txn::OnBound {
    let told = told.clone();
    std::sync::Arc::new(move |held: sip_txn::BoundPassed<'_>| {
        let owned = |v: Option<&str>| v.map(str::to_string);
        let named = (owned(held.call_ref), owned(held.call_id), owned(held.from_tag));
        told.lock().unwrap().push(named);
    })
}
