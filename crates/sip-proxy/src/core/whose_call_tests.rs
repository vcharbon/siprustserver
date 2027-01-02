//! Which call a message counts as of (ADR-0046 §8, ADR-0051 §5): the one its worker states,
//! wherever the message carries that word, for each leg of a call has a Call-ID of its own; and
//! never the one a peer states in the worker's place.

use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use async_trait::async_trait;
use futures_util::FutureExt;
use sip_message::{SipMessage, Transport};
use sip_net::UdpPacket;
use tokio::time::Instant;

use super::connections::tests::*;
use super::left_before_panic_tests::{injected, is_request};
use super::ProxyCoreBuilder;
use crate::addr::ProxyAddr;
use crate::registry::static_reg::StaticWorkerRegistry;
use crate::registry::WorkerEntry;
use crate::resolver::HostResolver;
use crate::strategies::forward_all::ForwardAllStrategy;

/// The start of the Call-ID of a leg whose messages panic the routing.
const PANICS: &str = "panics";
/// More than the calls in a row whose panics end the loop.
const MANY: usize = 40;

fn call_id(msg: &SipMessage) -> &str {
    match msg {
        SipMessage::Request(req) => req.call_id().as_str(),
        SipMessage::Response(resp) => resp.call_id().as_str(),
    }
}

/// A proxy over UDP that panics on every message of a leg named to.
fn proxy() -> Proxy {
    injected(Transport::Udp, |_, msg| {
        assert!(!call_id(msg).starts_with(PANICS), "expected: injected");
        None
    })
}

fn read_from(source: &str, text: String) -> UdpPacket {
    UdpPacket::unparsed(text.into_bytes(), at(source), None)
}

/// The Via of the worker on a request of the leg `leg` of the call `call`.
fn workers_via(call: &str, leg: &str) -> String {
    format!("Via: SIP/2.0/UDP {WORKER};branch=z9hG4bK-{leg};cr={call};lg={leg}\r\n")
}

/// The lines after the Vias of a `method` message of the leg `leg`.
fn rest(method: &str, leg: &str, to_tag: &str) -> String {
    format!(
        "Max-Forwards: 70\r\nFrom: <sip:svc@example.com>;tag=s\r\n\
         To: <sip:bob@example.com>{to_tag}\r\nCall-ID: {leg}\r\nCSeq: 1 {method}\r\n\
         Contact: <sip:svc@192.0.2.99>\r\nContent-Length: 0\r\n\r\n"
    )
}

/// The worker sends a `method` request of the leg `leg` of the call `call`.
fn of_the_worker(method: &str, call: &str, leg: &str) -> UdpPacket {
    let (via, rest) = (workers_via(call, leg), rest(method, leg, ""));
    read_from(WORKER, format!("{method} sip:bob@203.0.113.20 SIP/2.0\r\n{via}{rest}"))
}

/// The peer of the leg `leg` answers a request the worker sent it for the call `call`.
fn answer_of_a_peer(call: &str, leg: &str) -> UdpPacket {
    let ours = format!("Via: SIP/2.0/UDP {OUTSIDE};branch=z9hG4bKp-{leg}\r\n");
    let (via, rest) = (workers_via(call, leg), rest("MESSAGE", leg, ";tag=b"));
    read_from(CALLER, format!("SIP/2.0 200 OK\r\n{ours}{via}{rest}"))
}

/// The peer of the leg `leg` asks something in its dialog, at the Contact the worker gave it
/// for the call `call`.
fn request_of_a_peer(call: &str, leg: &str) -> UdpPacket {
    let via = format!("Via: SIP/2.0/UDP {CALLER};branch=z9hG4bKc-{leg}\r\n");
    let rest = rest("INFO", leg, ";tag=b");
    read_from(CALLER, format!("INFO sip:b2bua@{OUTSIDE};callRef={call} SIP/2.0\r\n{via}{rest}"))
}

/// A peer opens a call by the leg `leg`, under a Via that names the worker and the call `call`.
fn stated_by_a_peer(method: &str, call: &str, leg: &str) -> UdpPacket {
    let (via, rest) = (workers_via(call, leg), rest(method, leg, ""));
    read_from(CALLER, format!("{method} sip:bob@{OUTSIDE} SIP/2.0\r\n{via}{rest}"))
}

/// What of `packets`, read on the inside face or on the outside one, was served to its end:
/// the Call-IDs of the MESSAGEs forwarded. `None`: the loop ended on a panic.
async fn served(proxy: Proxy, is_inside: bool, packets: Vec<UdpPacket>) -> Option<Vec<String>> {
    let reads = async {
        if is_inside {
            proxy.reads_inside(packets).await
        } else {
            proxy.reads_outside(packets).await
        }
    };
    let sent = AssertUnwindSafe(reads).catch_unwind().await.ok()?;
    let messages = sent.iter().filter(|(_, _, _, msg)| is_request(msg, "MESSAGE"));
    Some(messages.map(|(_, _, _, msg)| call_id(msg).to_string()).collect())
}

/// Every leg of one call panics the routing, as the worker dials it, as its peer answers or as
/// its peer asks in its dialog: they are one call in the run that ends the loop, which serves
/// the next one.
#[tokio::test(start_paused = true)]
async fn the_legs_of_one_call_never_end_the_loop() {
    let leg = |n| format!("{PANICS}-{n}");
    let dialled = |n| of_the_worker("INVITE", "one", &leg(n));
    let answered = |n| answer_of_a_peer("one", &leg(n));
    let asked = |n| request_of_a_peer("one", &leg(n));
    let next = |is_inside| {
        if is_inside {
            of_the_worker("MESSAGE", "other", "next")
        } else {
            stated_by_a_peer("MESSAGE", "other", "next")
        }
    };
    let of_the_legs: [(&str, bool, Vec<UdpPacket>); 3] = [
        ("dialled", true, (0..MANY).map(dialled).collect()),
        ("answered", false, (0..MANY).map(answered).collect()),
        ("asked", false, (0..MANY).map(asked).collect()),
    ];
    let mut ends = Vec::new();
    for (which, is_inside, mut packets) in of_the_legs {
        let proxy = proxy();
        let metrics = proxy.core.metrics();
        packets.push(next(is_inside));
        let served = served(proxy, is_inside, packets).await;
        ends.push((which, served, metrics.handling_panics()));
    }
    let expected = ["dialled", "answered", "asked"];
    assert_eq!(ends, expected.map(|which| (which, Some(vec!["next".to_string()]), 40)));
}

/// A message served of another leg of a call in the run shows no other call served: the 32nd
/// call whose message panics ends the loop all the same.
#[tokio::test(start_paused = true)]
async fn a_leg_served_of_a_call_in_the_run_leaves_the_run() {
    for (served_leg_of, ends) in [("call-0", true), ("other", false)] {
        let panics =
            |n: usize| of_the_worker("INVITE", &format!("call-{n}"), &format!("panics-{n}"));
        let mut packets = vec![panics(0), of_the_worker("MESSAGE", served_leg_of, "a-leg")];
        packets.extend((1..32).map(panics));
        let ended = served(proxy(), true, packets).await.is_none();
        assert_eq!(ended, ends, "a leg of {served_leg_of} is served");
    }
}

/// What a peer states on its Via in a worker's place makes one call of none of its own: 32 that
/// panic end the loop.
#[tokio::test(start_paused = true)]
async fn the_calls_of_peers_count_apart_whatever_they_state() {
    let packets = (0..32).map(|n| stated_by_a_peer("INVITE", "one", &format!("{PANICS}-{n}")));
    assert_eq!(served(proxy(), false, packets.collect()).await, None);
}

/// Never answers.
struct Hung;

#[async_trait]
impl HostResolver for Hung {
    async fn resolve(&self, _: &str, _: u16, _: Instant) -> Vec<SocketAddr> {
        std::future::pending().await
    }
}

/// Nine calls of peers wait on the name their target is, each under a Via that states one same
/// call in the worker's place: none is charged to that call, whose share is less than nine.
#[tokio::test(start_paused = true)]
async fn a_peer_charges_no_lookup_to_the_call_it_states() {
    let worker = ProxyAddr::from(at(WORKER));
    let registry = StaticWorkerRegistry::from_entries(vec![WorkerEntry::alive("w1", worker)]);
    let strategy = Arc::new(ForwardAllStrategy::new(ProxyAddr::new("pool.example", 5060)));
    let inside = ProxyAddr::from(at(INSIDE));
    let core = ProxyCoreBuilder::for_test(inside, strategy, Arc::new(registry));
    let proxy = built(core.resolver(Arc::new(Hung)), Transport::Udp, 7);
    let metrics = proxy.core.metrics();
    let packets = (0..9).map(|n| stated_by_a_peer("MESSAGE", "one", &format!("own-{n}")));
    proxy.reads_outside(packets.collect()).await;
    assert_eq!(metrics.named_send_count("dropped_call_share"), 0);
}
