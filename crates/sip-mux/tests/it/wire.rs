//! The simulated system under test as raw datagrams, and the scene every
//! scenario shares: a mux on the simulated network under a paused clock,
//! beside the system's own socket.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sip_clock::Clock;
use sip_message::sniff::header_value;
use sip_mux::{Correlation, EndpointSpec, MuxCore, Role};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

pub const RECV: Duration = Duration::from_secs(20);

pub fn sut() -> SocketAddr {
    "192.0.2.1:5060".parse().unwrap()
}

pub fn callers() -> SocketAddr {
    "192.0.2.10:5060".parse().unwrap()
}

pub fn called() -> SocketAddr {
    "192.0.2.20:5062".parse().unwrap()
}

/// A mux with a caller socket and a called socket under `correlation`, its
/// pending ttl [`RECV`], and the system's socket.
pub struct Scene {
    pub core: Arc<MuxCore>,
    pub sut: Box<dyn UdpEndpoint>,
    sim: Arc<SimulatedSignalingNetwork>,
}

impl Scene {
    pub async fn new(correlation: Correlation) -> Self {
        let sim = Arc::new(SimulatedSignalingNetwork::new(1));
        let core = MuxCore::bind_on(
            sim.as_ref(),
            vec![
                EndpointSpec { addr: callers(), role: Role::Caller },
                EndpointSpec { addr: called(), role: Role::Callee },
            ],
            correlation,
            64,
            8,
            RECV,
            Clock::test_at(0),
        )
        .await
        .unwrap();
        let sut = sim.bind_udp(BindUdpOpts::new(sut(), 64)).await.unwrap();
        Self { core, sut, sim }
    }

    /// The next datagram the system receives.
    pub async fn sut_recv(&self) -> Vec<u8> {
        recv(self.sut.as_ref()).await
    }

    pub async fn sut_send(&self, datagram: &[u8], to: SocketAddr) {
        self.sut.send_to(datagram, to).await.unwrap();
    }

    /// The simulated network the mux and the system are bound on.
    pub fn fabric(&self) -> Arc<SimulatedSignalingNetwork> {
        self.sim.clone()
    }

    /// Every orphan of the mux so far.
    pub fn orphans(&self) -> u64 {
        self.core.stats().orphans_total()
    }
}

/// The next datagram `ep` receives; a panic when none comes within [`RECV`].
pub async fn recv(ep: &dyn UdpEndpoint) -> Vec<u8> {
    let pkt = tokio::time::timeout(RECV, ep.recv()).await.expect("recv timed out");
    pkt.expect("inbox closed").raw.to_vec()
}

/// Whether `ep` has nothing to read once the network settled.
pub async fn silent(ep: &dyn UdpEndpoint) -> bool {
    tokio::time::sleep(Duration::from_secs(1)).await;
    ep.try_recv().is_none()
}

pub fn first_line(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).lines().next().unwrap_or_default().to_string()
}

pub fn call_id(raw: &[u8]) -> String {
    header_value(raw, "Call-ID").expect("a Call-ID")
}

/// A request: `ruri` its Request-URI, `via` the address its sender takes
/// responses at, `to_tag` its dialog's remote tag once it has one, `extra`
/// header lines.
pub struct Request<'a> {
    pub method: &'a str,
    pub ruri: &'a str,
    pub via: SocketAddr,
    pub call_id: &'a str,
    pub cseq: u32,
    pub from: &'a str,
    pub to: &'a str,
    pub to_tag: Option<&'a str>,
    pub extra: &'a str,
}

impl Request<'_> {
    pub fn wire(&self) -> Vec<u8> {
        let Self { method, ruri, via, call_id, cseq, from, to, extra, .. } = self;
        let to_tag = self.to_tag.map(|tag| format!(";tag={tag}")).unwrap_or_default();
        let local = local_part(call_id);
        format!(
            "{method} {ruri} SIP/2.0\r\nVia: SIP/2.0/UDP {via};branch=z9hG4bK-{method}{cseq}-{local}\r\n\
             Max-Forwards: 70\r\nContact: <sip:ua@{via}>\r\nCall-ID: {call_id}\r\n{extra}\
             From: <{from}>;tag=f-{local}\r\nTo: <{to}>{to_tag}\r\nCSeq: {cseq} {method}\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }
}

/// The part of a Call-ID before its `@`: a token, fit for a tag or a branch.
fn local_part(call_id: &str) -> &str {
    call_id.split('@').next().unwrap_or(call_id)
}

/// The system's initial INVITE to the called socket: `user` dialled on the
/// Request-URI, `to_user` in the To.
pub fn invite_to_called(user: &str, to_user: &str, call_id: &str, extra: &str) -> Vec<u8> {
    let ruri = format!("sip:{user}@{}", called());
    let to = format!("sip:{to_user}@{}", called());
    Request {
        method: "INVITE",
        ruri: &ruri,
        via: sut(),
        call_id,
        cseq: 1,
        from: "sip:5550199@192.0.2.1",
        to: &to,
        to_tag: None,
        extra,
    }
    .wire()
}

/// The response `status` to `request`, its To tagged `tag` when it has none.
/// A 2xx to an INVITE carries the responder's Contact, at the address the
/// request's Request-URI names (RFC 3261 §13.3.1.4); a 2xx to a REGISTER
/// lists the binding the request made (§10.3).
pub fn response(request: &[u8], status: u16, tag: &str) -> Vec<u8> {
    let field = |name| header_value(request, name).expect("a header the request carries");
    let to = field("To");
    let to = if to.contains(";tag=") { to } else { format!("{to};tag={tag}") };
    let line = first_line(request);
    let contact = match (status, line.split(' ').next()) {
        (200..=299, Some("INVITE")) => format!("Contact: <sip:ua@{}>\r\n", request_uri_host(&line)),
        (200..=299, Some("REGISTER")) => format!("Contact: {}\r\n", field("Contact")),
        _ => String::new(),
    };
    format!(
        "SIP/2.0 {status} {}\r\nVia: {}\r\nCall-ID: {}\r\nFrom: {}\r\nTo: {to}\r\n\
         CSeq: {}\r\n{contact}Content-Length: 0\r\n\r\n",
        reason_phrase(status),
        field("Via"),
        field("Call-ID"),
        field("From"),
        field("CSeq"),
    )
    .into_bytes()
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        486 => "Busy Here",
        487 => "Request Terminated",
        491 => "Request Pending",
        other => panic!("no scenario answers {other}"),
    }
}

/// The host and port of the Request-URI on a request's first `line`.
fn request_uri_host(line: &str) -> &str {
    let uri = line.split(' ').nth(1).expect("a Request-URI");
    let host = uri.rsplit('@').next().unwrap_or(uri).trim_start_matches("sip:");
    host.split(';').next().unwrap_or(host)
}

/// The ACK of the non-2xx `final_response` to `invite` (RFC 3261
/// §17.1.1.3): the INVITE's Request-URI, top Via (its branch), From, Call-ID
/// and CSeq number, the final's To with its tag.
pub fn ack_of_non_2xx(invite: &[u8], final_response: &[u8]) -> Vec<u8> {
    let field = |raw, name| header_value(raw, name).expect("a header the exchange carries");
    let line = first_line(invite);
    let ruri = line.split(' ').nth(1).expect("a Request-URI");
    let cseq = field(invite, "CSeq");
    let number = cseq.split(' ').next().expect("a CSeq number");
    format!(
        "ACK {ruri} SIP/2.0\r\nVia: {}\r\nMax-Forwards: 70\r\nCall-ID: {}\r\nFrom: {}\r\n\
         To: {}\r\nCSeq: {number} ACK\r\nContent-Length: 0\r\n\r\n",
        field(invite, "Via"),
        field(invite, "Call-ID"),
        field(invite, "From"),
        field(final_response, "To"),
    )
    .into_bytes()
}

/// A request in the dialog `invite` opened, `tag` the called side's tag.
pub fn in_dialog(invite: &[u8], method: &str, cseq: u32, tag: &str, via: SocketAddr) -> Vec<u8> {
    let call_id = call_id(invite);
    let to = header_value(invite, "To").unwrap();
    let from = header_value(invite, "From").unwrap();
    let local = local_part(&call_id);
    format!(
        "{method} sip:ua@{} SIP/2.0\r\nVia: SIP/2.0/UDP {via};branch=z9hG4bK-{method}{cseq}-{local}\r\n\
         Max-Forwards: 70\r\nCall-ID: {call_id}\r\nFrom: {from}\r\nTo: {to};tag={tag}\r\n\
         CSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n",
        called(),
    )
    .into_bytes()
}

/// The rest of a call the system dialled and `ep` took the INVITE of: `ep`
/// answers 200, the system ACKs, then hangs up and `ep` answers the BYE.
pub async fn answer_and_hang_up(scene: &Scene, ep: &dyn UdpEndpoint, invite: &[u8]) {
    ep.send_to(&response(invite, 200, "e1"), sut()).await.unwrap();
    let ok = scene.sut_recv().await;
    assert_eq!((first_line(&ok), call_id(&ok)), ("SIP/2.0 200 OK".into(), call_id(invite)));
    scene.sut_send(&in_dialog(invite, "ACK", 1, "e1", sut()), called()).await;
    assert!(first_line(&recv(ep).await).starts_with("ACK "));
    scene.sut_send(&in_dialog(invite, "BYE", 2, "e1", sut()), called()).await;
    let bye = recv(ep).await;
    assert!(first_line(&bye).starts_with("BYE "));
    ep.send_to(&response(&bye, 200, "e1"), sut()).await.unwrap();
    let bye_ok = scene.sut_recv().await;
    assert_eq!(header_value(&bye_ok, "CSeq").as_deref(), Some("2 BYE"));
}
