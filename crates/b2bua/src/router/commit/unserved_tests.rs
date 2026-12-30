//! What a call does when an emission of it names no leg of its record on a
//! worker of several homes, the arm of `CannotLeave::UnservedHome` a worker a
//! spawn accepts is not shown never to reach (ADR-0080): nothing leaves on
//! any home, the emission is counted, and a request that would open a client
//! transaction fails at once, as a dead hop's does; the call goes on and ends
//! as it would have.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua_core::effects::{OutboundBody, OutboundSipEffect, OutboundTxnMode};
use b2bua_sdk::rewrite::Provenance;
use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::emit;
use crate::cdr::InMemoryCdrWriter;
use crate::config::{B2buaConfig, Home};
use crate::decision::ScriptedDecisionEngine;
use crate::node::test_deps::test_deps;
use crate::B2buaCore;

const NORTH: &str = "192.0.2.10:5060";
const SOUTH: &str = "198.51.100.10:5060";
const ALICE: &str = "192.0.2.1:5060";
const BOB: &str = "192.0.2.20:5060";
const NOWHERE: &str = "192.0.2.30:5060";
const CALL_ID: &str = "unserved@192.0.2.1";

fn at(addr: &str) -> SocketAddr {
    addr.parse().expect("an address")
}

/// A worker whose first home is north, at its own address, and whose second
/// is south.
fn two_homes() -> B2buaConfig {
    let home = |name: &str, addr: &str| Home {
        transport: sip_message::Transport::Udp,
        name: name.into(),
        ip: at(addr).ip().try_into().expect("a home address"),
        port: at(addr).port(),
        contact_host: None,
        contact_port: None,
        realm: None,
    };
    B2buaConfig {
        self_ordinal: "w0".into(),
        sip_local_ip: at(NORTH).ip().to_string(),
        sip_local_port: at(NORTH).port(),
        homes: vec![home("north", NORTH), home("south", SOUTH)],
        ..Default::default()
    }
}

/// The next datagram `ep` receives within `wait` whose first line starts
/// with `start`, as text.
async fn next_starting(ep: &dyn UdpEndpoint, start: &str, wait: Duration) -> Option<String> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let packet = tokio::time::timeout_at(deadline, ep.recv()).await.ok()??;
        let text = String::from_utf8_lossy(&packet.raw).to_string();
        if text.starts_with(start) {
            return Some(text);
        }
    }
}

/// The value of `text`'s first header line `name`.
fn header<'a>(text: &'a str, name: &str) -> &'a str {
    let prefix = format!("{name}:");
    let line = text.lines().find(|l| l.starts_with(&prefix)).expect("the header is present");
    line[prefix.len()..].trim()
}

/// The response `status` that answers `request`, its To tagged `tag`.
fn answer(request: &str, status: &str, tag: Option<&str>) -> String {
    let vias: String =
        request.lines().filter(|l| l.starts_with("Via:")).map(|l| format!("{l}\r\n")).collect();
    let tag = tag.map(|tag| format!(";tag={tag}")).unwrap_or_default();
    format!(
        "SIP/2.0 {status}\r\n{vias}From: {}\r\nTo: {}{tag}\r\nCall-ID: {}\r\nCSeq: {}\r\n\
         Content-Length: 0\r\n\r\n",
        header(request, "From"),
        header(request, "To"),
        header(request, "Call-ID"),
        header(request, "CSeq"),
    )
}

/// An INFO of the call, emitted for the leg `ghost` its record lacks, its
/// top Via naming no home of the worker.
fn info_naming_no_leg() -> OutboundSipEffect {
    let raw = format!(
        "INFO sip:bob@{NOWHERE} SIP/2.0\r\nVia: SIP/2.0/UDP 203.0.113.9:5060;branch=z9hG4bK-ghost\r\n\
         Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.1>;tag=w0-tag\r\n\
         To: <sip:bob@192.0.2.20>;tag=bob\r\nCall-ID: 1-{CALL_ID}\r\nCSeq: 2 INFO\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let Ok(SipMessage::Request(request)) = CustomParser::new().parse(raw.as_bytes()) else {
        unreachable!("a fixed INFO parses")
    };
    OutboundSipEffect {
        body: OutboundBody::Request(request),
        mode: OutboundTxnMode::NewClient(call::TxnKind::NonInvite),
        destination: (at(NOWHERE).ip().to_string(), at(NOWHERE).port()),
        label: "INFO → ghost".into(),
        leg_id: Some("ghost".into()),
        provenance: Provenance::Authored,
        from_leg: None,
    }
}

/// alice's call rings bob on the north home; an INFO of it naming no leg
/// its record holds cannot leave: nothing reaches its hop or either party,
/// it is counted, and its transaction fails at once. bob refuses 486, alice
/// takes it, and the call is released with its one CDR.
#[tokio::test(start_paused = true)]
async fn an_emission_naming_no_leg_on_a_worker_of_several_homes_leaves_nothing_and_the_call_goes_on(
) {
    let net = SimulatedSignalingNetwork::new(1);
    let bind = |addr: &'static str| net.bind_udp(BindUdpOpts::new(at(addr), 64));
    let homes = vec![bind(NORTH).await.expect("north"), bind(SOUTH).await.expect("south")];
    let (alice, bob) = (bind(ALICE).await.expect("alice"), bind(BOB).await.expect("bob"));
    let nowhere = bind(NOWHERE).await.expect("the INFO's hop");
    let mut deps = test_deps(two_homes(), Clock::test_at(0), 1);
    let (bob_ip, bob_port) = (at(BOB).ip().to_string(), at(BOB).port());
    deps.decision = Arc::new(ScriptedDecisionEngine::route_all_to(&bob_ip, bob_port));
    let cdr = InMemoryCdrWriter::new();
    deps.cdr = Arc::new(cdr.clone());
    let metrics = deps.metrics.clone();
    let core = B2buaCore::spawn_homed(homes, deps, Vec::new(), None).expect("two homes");
    let ctx = core.router_ctx();

    let invite = format!(
        "INVITE sip:bob@{NORTH} SIP/2.0\r\nVia: SIP/2.0/UDP {ALICE};branch=z9hG4bK-alice\r\n\
         Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.1>;tag=alice\r\nTo: <sip:bob@192.0.2.10>\r\n\
         Call-ID: {CALL_ID}\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{ALICE}>\r\n\
         Content-Length: 0\r\n\r\n"
    );
    alice.send_to(invite.as_bytes(), at(NORTH)).await.expect("alice's INVITE leaves");
    let wait = Duration::from_secs(1);
    let dialled = next_starting(bob.as_ref(), "INVITE ", wait).await.expect("bob is dialled");
    bob.send_to(answer(&dialled, "100 Trying", None).as_bytes(), at(NORTH)).await.unwrap();
    let call_ref = call::derive_call_ref("w0", CALL_ID, "alice");
    let call = ctx.state.resident(&call_ref).expect("alice's call is resident");

    emit(ctx, &call_ref, &call, &info_naming_no_leg(), ctx.clock.now_ms()).await;
    assert_eq!(metrics.outbound_unsent_of("unserved_home", "request"), 1, "the INFO is counted");
    assert!(next_starting(nowhere.as_ref(), "", wait).await.is_none(), "nothing reaches its hop");
    assert!(next_starting(bob.as_ref(), "", wait).await.is_none(), "bob hears nothing more");
    assert!(next_starting(alice.as_ref(), "SIP/2.0 4", wait).await.is_none(), "alice rings on");
    assert!(ctx.state.contains(&call_ref), "the call goes on");

    bob.send_to(answer(&dialled, "486 Busy Here", Some("bob")).as_bytes(), at(NORTH))
        .await
        .unwrap();
    next_starting(bob.as_ref(), "ACK ", wait).await.expect("bob's 486 is ACKed");
    let busy = next_starting(alice.as_ref(), "SIP/2.0 486", wait).await.expect("alice takes it");
    let ack = format!(
        "ACK sip:bob@{NORTH} SIP/2.0\r\nVia: SIP/2.0/UDP {ALICE};branch=z9hG4bK-alice\r\n\
         Max-Forwards: 70\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {CALL_ID}\r\nCSeq: 1 ACK\r\n\
         Content-Length: 0\r\n\r\n",
        header(&busy, "From"),
        header(&busy, "To"),
    );
    alice.send_to(ack.as_bytes(), at(NORTH)).await.expect("alice's ACK leaves");
    tokio::time::sleep(Duration::from_secs(40)).await;
    sip_clock::testkit::settle().await;
    assert_eq!(ctx.state.active_count(), 0, "the call is released");
    assert_eq!(cdr.snapshot().len(), 1, "with its CDR");
}
