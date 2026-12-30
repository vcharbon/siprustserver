//! A layer spawned on two homes, two local addresses (ADR-0079), over the
//! recorded fabric and its RFC gate. A server transaction answers from the
//! home its request arrived on; a client transaction sends, retransmits,
//! cancels and ACKs from the home its request was sent on; a response that
//! arrives on another home than its client transaction's is dropped and
//! counted (RFC 3261 §18.1.2); a request the parser refuses is answered from
//! the home it arrived on, naming that home. A message arriving on one home
//! never acts on, is never answered from, and spends nothing of, a
//! transaction or a held state of the other: a copy of a request arriving on
//! the other home is dropped and counted, a CANCEL or an ACK matches only a
//! transaction of its home, and each home keeps its own budgets.

mod boundary;
mod budget;
mod client;
mod collision;
mod fairness;
mod held;
mod late;
mod rare;
mod retired;
mod seeds;
mod server;
mod spawn;
mod unserved;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use scenario_harness::Harness;
use sip_message::{CustomParser, SipMessage, SipParser, SipRequest, SipResponse};
use sip_net::{UaRole, UdpEndpoint};
use sip_txn::{
    CancelledInvite, Home, HomeId, IdGen, TransactionConfig, TransactionEvent, TransactionEvents,
    TransactionLayer,
};

use crate::common::addr;

pub const FIRST: &str = "192.0.2.1:5060";
pub const SECOND: &str = "192.0.2.2:5060";
/// The party whose calls the scenarios run.
pub const PEER: &str = "198.51.100.10:5060";
/// A party of another network than the one the peer's call is on.
pub const OTHER: &str = "198.51.100.20:5060";
pub const ON_SECOND: HomeId = HomeId::new(1);
const TRANSIT: u64 = 5;

/// A layer on the homes `FIRST` and `SECOND`, each advertised by its own
/// name, the peer and the other party.
pub struct Node {
    pub harness: Harness,
    pub txn: TransactionLayer,
    pub events: TransactionEvents,
    pub peer: Box<dyn UdpEndpoint>,
    pub other: Box<dyn UdpEndpoint>,
}

/// The layer's configuration in these scenarios: nothing held.
pub fn config() -> TransactionConfig {
    TransactionConfig::new(Arc::new(IdGen::seeded(0x5EC0)))
}

/// The configuration of a consumer that releases what it holds, at the
/// B2BUA's bounds: the ACK of a non-2xx final and a CANCEL's answers held
/// up to the §17.2.1 bound each.
pub fn held() -> TransactionConfig {
    let bound = sip_txn::timers::TRYING_BOUND;
    TransactionConfig { ack_bound_ms: bound, cancel_bound_ms: bound, ..config() }
}

impl Node {
    pub async fn spawn(scenario: &str) -> Node {
        Self::spawn_with(scenario, config()).await
    }

    pub async fn spawn_with(scenario: &str, config: TransactionConfig) -> Node {
        let harness = Harness::with_transit_delay(scenario, TRANSIT);
        Self::spawn_over(harness, config, |first| first).await
    }

    /// [`spawn_with`](Self::spawn_with) for a scenario that reads a resend.
    pub async fn spawn_resending(scenario: &str, config: TransactionConfig) -> Node {
        let harness = Harness::with_hop_resends(scenario, TRANSIT);
        Self::spawn_over(harness, config, |first| first).await
    }

    /// [`spawn_with`](Self::spawn_with) on `harness`, the first home's endpoint
    /// as `over` wraps it.
    pub async fn spawn_over(
        harness: Harness,
        config: TransactionConfig,
        over: impl FnOnce(Box<dyn UdpEndpoint>) -> Box<dyn UdpEndpoint>,
    ) -> Node {
        let roles = HashSet::from([UaRole::Uac, UaRole::Uas]);
        let (first, _) = harness.bind_sut_with_roles("first-home", FIRST, roles.clone()).await;
        let first = over(first);
        let (second, _) = harness.bind_sut_with_roles("second-home", SECOND, roles).await;
        let (peer, _) = harness.bind_peer("peer", PEER).await;
        let (other, _) = harness.bind_peer("other", OTHER).await;
        let homes = vec![
            Home {
                endpoint: first,
                advertised: Some("first.example.com".to_string()),
                peers_over: None,
                realm: None,
            },
            Home {
                endpoint: second,
                advertised: Some("second.example.com".to_string()),
                peers_over: None,
                realm: None,
            },
        ];
        let parser = Arc::new(CustomParser::new());
        let (txn, events) =
            TransactionLayer::spawn_homed(homes, parser, config).expect("two homes are served");
        Node { harness, txn, events, peer, other }
    }

    /// The peer sends `raw`, its lines ended CRLF, to `home`.
    pub async fn send(&self, home: &str, raw: &str) {
        send_from(self.peer.as_ref(), home, raw).await;
    }

    /// The other party sends `raw`, its lines ended CRLF, to `home`.
    pub async fn send_as_other(&self, home: &str, raw: &str) {
        send_from(self.other.as_ref(), home, raw).await;
    }

    /// Every datagram the peer received since the last call, with the
    /// address it left from.
    pub fn received(&self) -> Vec<(SocketAddr, SipMessage)> {
        arrivals(self.peer.as_ref())
    }

    /// Every datagram the other party received since the last call, with
    /// the address it left from.
    pub fn other_received(&self) -> Vec<(SocketAddr, SipMessage)> {
        arrivals(self.other.as_ref())
    }

    /// Every event the layer gave since the last call.
    pub fn events(&mut self) -> Vec<TransactionEvent> {
        std::iter::from_fn(|| self.events.try_recv().ok()).collect()
    }

    /// Every message handed up since the last call, with its home.
    pub fn handed_up(&mut self) -> Vec<(HomeId, SipMessage)> {
        messages(self.events())
    }

    /// The one request handed up since the last call, which arrived on the
    /// second home.
    pub fn request_on_second(&mut self) -> SipRequest {
        self.request_on(ON_SECOND)
    }

    /// The one request handed up since the last call, which arrived on `on`.
    pub fn request_on(&mut self, on: HomeId) -> SipRequest {
        match self.handed_up().as_slice() {
            [(home, SipMessage::Request(req))] => {
                assert_eq!(*home, on, "handed up with the home it arrived on");
                req.clone()
            }
            other => panic!("one request handed up: {other:?}"),
        }
    }

    /// Releases what is held of the CANCEL of the INVITE of CSeq `cseq` under
    /// `call_id` that arrived on `home`, from the party there.
    pub async fn release_cancel(&self, call_id: &str, cseq: u32, home: HomeId) -> bool {
        let party = if home == ON_SECOND { PEER } else { OTHER };
        let peer = self.txn.peer_at(addr(party), home).map(|name| name.shared());
        let end = CancelledInvite::End;
        let released = self.txn.release_cancel_from(call_id, "peer", cseq, end, home, peer);
        released.await.expect("a home served")
    }

    pub async fn finish(self) {
        let Node { harness, txn, events, peer, other } = self;
        drop((txn, events, peer, other));
        let _ = harness.finish().await;
    }
}

async fn send_from(from: &dyn UdpEndpoint, home: &str, raw: &str) {
    let wire = raw.replace('\n', "\r\n");
    from.send_to(wire.as_bytes(), addr(home)).await.expect("the party sends");
}

fn arrivals(at: &dyn UdpEndpoint) -> Vec<(SocketAddr, SipMessage)> {
    std::iter::from_fn(|| at.try_recv())
        .map(|p| (p.src, CustomParser::new().parse(&p.raw).expect("the node sends SIP")))
        .collect()
}

/// The messages among `events`, each with the home it arrived on.
pub fn messages(events: Vec<TransactionEvent>) -> Vec<(HomeId, SipMessage)> {
    events
        .into_iter()
        .filter_map(|event| match event {
            TransactionEvent::Message { message, home, .. } => Some((home, *message)),
            _ => None,
        })
        .collect()
}

/// Every datagram of `out` left from `home`.
pub fn assert_all_from(home: &str, out: &[(SocketAddr, SipMessage)]) {
    let sources: Vec<_> = out.iter().map(|(src, m)| format!("{} from {src}", line_of(m))).collect();
    assert!(
        out.iter().all(|(src, _)| *src == addr(home)),
        "nothing leaves from another home than {home}: {sources:?}"
    );
}

/// Every datagram of `out` left from the second home.
pub fn assert_all_from_second(out: &[(SocketAddr, SipMessage)]) {
    assert_all_from(SECOND, out);
}

/// The status and CSeq method of a response, the method of a request.
pub fn line_of(message: &SipMessage) -> String {
    match message {
        SipMessage::Response(r) => format!("{} {}", r.status(), r.cseq().method()),
        SipMessage::Request(r) => r.method().to_string(),
    }
}

/// The [`line_of`] each datagram of `out`.
pub fn wire_of(out: &[(SocketAddr, SipMessage)]) -> Vec<String> {
    out.iter().map(|(_, m)| line_of(m)).collect()
}

/// The response of `out` of `status`.
pub fn response_of(out: &[(SocketAddr, SipMessage)], status: u16) -> SipResponse {
    out.iter()
        .find_map(|(_, m)| match m {
            SipMessage::Response(r) if r.status() == status => Some(r.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("a {status} among {:?}", wire_of(out)))
}

/// A request of the peer toward `home`, on the branch and Call-ID given; its
/// To carries `to_tag` when there is one.
pub fn peer_request(method: &str, home: &str, call: (&str, &str), to_tag: Option<&str>) -> String {
    party_request(PEER, method, home, call, to_tag)
}

/// [`peer_request`] sent by the party at `from`, which its Via and Contact
/// name.
pub fn party_request(
    from: &str,
    method: &str,
    home: &str,
    call: (&str, &str),
    to_tag: Option<&str>,
) -> String {
    party_request_at(from, (method, 1), home, call, to_tag)
}

/// [`party_request`] of CSeq number `cseq`.
pub fn party_request_at(
    from: &str,
    (method, cseq): (&str, u32),
    home: &str,
    (branch, call_id): (&str, &str),
    to_tag: Option<&str>,
) -> String {
    let to_tag = to_tag.map(|tag| format!(";tag={tag}")).unwrap_or_default();
    let contact =
        if method == "INVITE" { format!("Contact: <sip:1555@{from}>\n") } else { String::new() };
    format!(
        "{method} sip:555@{home} SIP/2.0\n\
         Via: SIP/2.0/UDP {from};branch={branch}\n\
         Max-Forwards: 70\n\
         From: <sip:1555@198.51.100.10>;tag=peer\n\
         To: <sip:555@192.0.2.2>{to_tag}\n\
         Call-ID: {call_id}\n\
         CSeq: {cseq} {method}\n\
         {contact}\
         Content-Length: 0\n\n"
    )
}

/// The node's response to the peer's INVITE on the branch and Call-ID
/// given, under the To-tag `node`.
pub fn node_response(status: u16, reason: &str, call: (&str, &str)) -> SipResponse {
    node_response_to(PEER, status, reason, call)
}

/// [`node_response`] to the INVITE of the party at `from`.
pub fn node_response_to(from: &str, status: u16, reason: &str, call: (&str, &str)) -> SipResponse {
    node_response_at(from, (status, reason), ("INVITE", 1), call)
}

/// [`node_response_to`] the request of CSeq `cseq` and `method`.
pub fn node_response_at(
    from: &str,
    status: (u16, &str),
    request: (&str, u32),
    call: (&str, &str),
) -> SipResponse {
    node_response_on(SECOND, from, status, request, call)
}

/// [`node_response_at`] as the home `home` gives it: a 2xx to an INVITE
/// names `home` as the node's Contact, the dialog's remote target there
/// (RFC 3261 §12.1.1).
pub fn node_response_on(
    home: &str,
    from: &str,
    (status, reason): (u16, &str),
    (method, cseq): (&str, u32),
    (branch, call_id): (&str, &str),
) -> SipResponse {
    let contact = match method {
        "INVITE" if status < 300 => format!("Contact: <sip:555@{home}>\n"),
        "OPTIONS" if status < 300 => "Allow: INVITE, ACK, CANCEL, BYE, OPTIONS\n".to_string(),
        _ => String::new(),
    };
    let raw = format!(
        "SIP/2.0 {status} {reason}\n\
         Via: SIP/2.0/UDP {from};branch={branch}\n\
         From: <sip:1555@198.51.100.10>;tag=peer\n\
         To: <sip:555@192.0.2.2>;tag=node\n\
         Call-ID: {call_id}\n\
         CSeq: {cseq} {method}\n\
         {contact}\
         Content-Length: 0\n\n"
    );
    match CustomParser::new().parse(raw.replace('\n', "\r\n").as_bytes()) {
        Ok(SipMessage::Response(resp)) => resp,
        other => panic!("a response: {other:?}"),
    }
}

/// A request of the node toward the peer, sent by the second home.
pub fn node_request(method: &str, call: (&str, &str)) -> SipRequest {
    node_request_in(method, call, Dialog::default())
}

/// Where a request of the node stands: the call its top Via files it under
/// (`cr`), the peer's To-tag once a dialog is up, its CSeq number.
#[derive(Clone, Copy)]
pub struct Dialog<'a> {
    pub call_ref: Option<&'a str>,
    pub to_tag: Option<&'a str>,
    pub cseq: u32,
}

impl Default for Dialog<'_> {
    fn default() -> Self {
        Dialog { call_ref: None, to_tag: None, cseq: 1 }
    }
}

/// [`node_request`] standing where `dialog` says.
pub fn node_request_in(
    method: &str,
    (branch, call_id): (&str, &str),
    Dialog { call_ref, to_tag, cseq }: Dialog<'_>,
) -> SipRequest {
    let contact =
        if method == "INVITE" { format!("Contact: <sip:555@{SECOND}>\n") } else { String::new() };
    let call_ref = call_ref.map(|cr| format!(";cr={cr}")).unwrap_or_default();
    let to_tag = to_tag.map(|tag| format!(";tag={tag}")).unwrap_or_default();
    let raw = format!(
        "{method} sip:1555@{PEER} SIP/2.0\n\
         Via: SIP/2.0/UDP {SECOND};branch={branch}{call_ref}\n\
         Max-Forwards: 70\n\
         From: <sip:555@192.0.2.2>;tag=node\n\
         To: <sip:1555@198.51.100.10>{to_tag}\n\
         Call-ID: {call_id}\n\
         CSeq: {cseq} {method}\n\
         {contact}\
         Content-Length: 0\n\n"
    );
    match CustomParser::new().parse(raw.replace('\n', "\r\n").as_bytes()) {
        Ok(SipMessage::Request(req)) => req,
        other => panic!("a request: {other:?}"),
    }
}

/// The peer's response to the node's request of `method` on the branch and
/// Call-ID given.
pub fn peer_response(status: u16, reason: &str, method: &str, call: (&str, &str)) -> String {
    peer_response_in(status, reason, (method, 1), call)
}

/// [`peer_response`] to the request of CSeq `cseq` and `method`.
pub fn peer_response_in(
    status: u16,
    reason: &str,
    (method, cseq): (&str, u32),
    (branch, call_id): (&str, &str),
) -> String {
    let contact = match method {
        "INVITE" if status < 300 => format!("Contact: <sip:1555@{PEER}>\n"),
        "OPTIONS" if status < 300 => "Allow: INVITE, ACK, CANCEL, BYE, OPTIONS\n".to_string(),
        _ => String::new(),
    };
    format!(
        "SIP/2.0 {status} {reason}\n\
         Via: SIP/2.0/UDP {SECOND};branch={branch}\n\
         From: <sip:555@192.0.2.2>;tag=node\n\
         To: <sip:1555@198.51.100.10>;tag=peer\n\
         Call-ID: {call_id}\n\
         CSeq: {cseq} {method}\n\
         {contact}\
         Content-Length: 0\n\n"
    )
}
