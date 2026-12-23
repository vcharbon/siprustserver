//! One connection that its peer keeps full, each message taken costing the node
//! 5 ms: its own new calls are refused, since each has waited unread. A caller
//! on another connection to the same home is served, and so is one on the node's
//! UDP home (ADR-0085 §5).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut, InboundPace};
use scenario_harness::callflow::{hangup, ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Harness, WaiverScope};
use sip_net::stream::ByteStreams;
use sip_net::SignalingNetwork;
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TCP: &str = "192.0.2.10:5070";
const UDP: &str = "192.0.2.10:5060";
const BUSY: &str = "198.51.100.9:49152";
const CAROL: &str = "192.0.2.3:5060";

/// The `n`th request of the busy peer: every tenth a new call once the
/// connection has long been behind, the others an INFO in a dialog the node does
/// not hold.
fn request(n: usize) -> String {
    let (method, to_tag, contact) = match n {
        120.. if n % 10 == 9 => {
            ("INVITE", "", format!("Contact: <sip:busy@{BUSY};transport=tcp>\r\n"))
        }
        _ => ("INFO", ";tag=x", String::new()),
    };
    format!(
        "{method} sip:x@{TCP} SIP/2.0\r\nVia: SIP/2.0/TCP {BUSY};branch=z9hG4bK-b{n}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:busy@{BUSY}>;tag=b{n}\r\nTo: <sip:x@{TCP}>{to_tag}\r\n\
         {contact}Call-ID: busy-{n}\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
    )
}

#[tokio::test(start_paused = true)]
async fn a_busy_connection_refuses_its_own_new_calls_and_no_other_callers() {
    let net = SimulatedSignalingNetwork::new(5);
    let h = Harness::over_connections_at("busy-connection", net.clone(), &[TCP, CAROL]);
    let alice = h.agent("alice", "192.0.2.1:5060").await;
    let bob = h.agent("bob", "192.0.2.2:5060").await;
    let carol = h.agent("carol", CAROL).await;
    let pace = InboundPace::new();
    let sut = B2buaSut::route_all_to("192.0.2.2", 5060)
        .inbound_pace(pace.clone())
        .first_home("tcp")
        .with_home("udp", UDP);
    let sut = sut.start(&h, "b2bua", TCP).await;
    let (from, node): (SocketAddr, SocketAddr) = (BUSY.parse().unwrap(), TCP.parse().unwrap());
    h.name_connection("busy", from);
    let why = "a peer that only floods reads its answers and acknowledges none";
    h.waive(WaiverScope::rule("unacked-invite-non-2xx-final", why).on_party("busy"));

    let busy = net.streams().connect(from, node).await.expect("connects");
    let (mut answers, mut requests) = tokio::io::split(busy);
    let heard = Arc::<Mutex<Vec<u8>>>::default();
    let hearing = heard.clone();
    tokio::spawn(async move {
        let mut piece = [0u8; 65_536];
        while let Ok(read @ 1..) = answers.read(&mut piece).await {
            hearing.lock().unwrap().extend_from_slice(&piece[..read]);
        }
    });
    pace.set(Duration::from_millis(5));
    let flood: String = (0..600).map(request).collect();
    requests.write_all(flood.as_bytes()).await.expect("writes");

    h.advance(Duration::from_millis(1_000)).await;
    let on_udp: SocketAddr = UDP.parse().unwrap();
    for (caller, through) in [(&alice, on_udp), (&carol, node), (&alice, on_udp)] {
        let mut call = caller.invite(&bob).with_sdp(OFFER_SDP).through(through).send().await;
        bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        h.advance(Duration::from_millis(200)).await;
        hangup(&mut dialog, &bob).await;
    }
    let counted = net.stream_counters();
    let (_, home) = counted.iter().find(|(at, _)| *at == node).expect("the TCP home");
    assert_eq!(home.unread, 1, "its connection is still behind");
    h.advance(Duration::from_secs(3)).await;
    let heard = String::from_utf8(heard.lock().unwrap().clone()).expect("text");
    let refused = heard.split("SIP/2.0 ").filter(|m| m.starts_with("503 ")).count();
    assert_eq!(refused, 48, "each of its own new calls is refused");
    settle_until(|| sut.is_reaped()).await;
    let _ = h.finish().await;
}
