//! Correlated cells behind a stateless proxy (RFC 3261 §16.11), which keeps
//! the Call-ID, the headers and the Request-URI of every request it relays:
//! the called side's leg bears its caller's Call-ID.

use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use scenario_harness::{
    forwarded_request, forwarded_response, request_next_hop, response_next_hop,
};
use sip_message::parser::custom::CustomParser;
use sip_message::serializer::serialize;
use sip_message::{SipMessage, SipParser};

use super::{assert_passed_at_once, run, Cell, Pace, System};
use crate::plain_batch::{fixture, scratch};

/// A stateless proxy relaying on its own thread, Record-Routing each
/// dialog: a request goes to its next hop (§16.6), the called address where
/// that is none or the proxy itself; a response to its next Via. Stopped
/// when dropped.
pub(super) struct Proxy {
    stopped: Arc<AtomicBool>,
    relay: Option<JoinHandle<()>>,
}

impl Proxy {
    /// The proxy at `at`, relaying the calls it takes to `called`.
    pub(super) fn start(at: SocketAddr, called: SocketAddr) -> Self {
        let socket = UdpSocket::bind(at).expect("the proxy's socket");
        socket.set_read_timeout(Some(Duration::from_millis(20))).expect("its read timeout");
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        let relay = std::thread::spawn(move || relay(&socket, called, &stop));
        Proxy { stopped, relay: Some(relay) }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(relay) = self.relay.take() {
            relay.join().expect("the proxy's thread");
        }
    }
}

/// Each datagram `socket` receives relayed, until `stopped`.
fn relay(socket: &UdpSocket, called: SocketAddr, stopped: &AtomicBool) {
    let at = socket.local_addr().expect("its address");
    let parser = CustomParser::built();
    let mut buf = vec![0u8; 65_536];
    while !stopped.load(Ordering::SeqCst) {
        let Ok((len, _)) = socket.recv_from(&mut buf) else { continue };
        let Ok(message) = parser.parse(&buf[..len]) else { continue };
        if let Some((relayed, to)) = relayed(message, at, called) {
            socket.send_to(&serialize(&relayed), to).expect("a relayed send");
        }
    }
}

/// `message` as the proxy at `at` relays it, and where: a request on the
/// branch its own top Via's derives (§16.11), so a CANCEL and the ACK of a
/// failure take the branch of the INVITE they follow.
fn relayed(
    message: SipMessage,
    at: SocketAddr,
    called: SocketAddr,
) -> Option<(SipMessage, SocketAddr)> {
    match message {
        SipMessage::Request(request) => {
            let branch = format!("{}-sl", request.top_via().branch()?);
            let out = forwarded_request(&request, at, &branch);
            let to = request_next_hop(&out).filter(|hop| *hop != at).unwrap_or(called);
            Some((SipMessage::Request(out), to))
        }
        SipMessage::Response(response) => {
            let out = forwarded_response(&response, at);
            let to = response_next_hop(&out)?;
            Some((SipMessage::Response(out), to))
        }
    }
}

/// Three cells of `alice-calls-bob` written under `dir`, the caller's `100`
/// optional: a stateless proxy sends none (§16.11), and the called side
/// sends none.
fn proxied(dir: &Path) -> [Cell; 3] {
    let from = fixture("alice-calls-bob");
    let case = dir.join("alice-calls-bob-proxied");
    std::fs::create_dir_all(case.join("resources")).expect("the case's directory");
    for resource in ["offer.sdp", "answer.sdp"] {
        let (source, copy) = (from.join("resources").join(resource), case.join("resources"));
        std::fs::copy(source, copy.join(resource)).expect("a resource");
    }
    let text = std::fs::read_to_string(from.join("scenario.json")).expect("the fixture");
    let mut document: serde_json::Value = serde_json::from_str(&text).expect("its JSON");
    let steps = document["flow"].as_array_mut().expect("its flow");
    let trying = steps.iter_mut().find(|step| step["id"] == "s2").expect("the caller's 100");
    trying["optional"] = true.into();
    std::fs::write(case.join("scenario.json"), document.to_string()).expect("the case");
    std::array::from_fn(|_| Cell { case: case.clone(), callee: None })
}

#[test]
fn cells_dialling_one_party_told_apart_by_a_header_pass_at_once_behind_a_system_keeping_the_call_id(
) {
    let ran = run(
        "correlated-header-kept",
        serde_json::json!({ "strategy": "header", "name": "X-Cell-Token" }),
        &proxied(&scratch("correlated-header-kept-case")),
        Pace::AllAtOnce,
        System::KeepsTheCallId,
    );

    assert_passed_at_once(&ran);
}

#[test]
fn cells_dialling_one_party_told_apart_by_the_call_id_pass_at_once_behind_a_system_keeping_it() {
    let ran = run(
        "correlated-call-id-kept",
        serde_json::json!({ "strategy": "call-id", "extract": "^(.+)$" }),
        &proxied(&scratch("correlated-call-id-kept-case")),
        Pace::AllAtOnce,
        System::KeepsTheCallId,
    );

    assert_passed_at_once(&ran);
}
