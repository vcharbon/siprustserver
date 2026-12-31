//! A message the rules answer on a call going away, and that changes nothing
//! of it, costs the calls beside it nothing (ADR-0057 §4): its turn is no
//! write, and what it leaves on the record stays within twice the record-size
//! cap, however many come.

use b2bua_core::turn_driver::{Driver, Session, Step, ALICE};
use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState, MsgpackCodec};
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipParser};

use super::process::process;
use super::resolve::resolve;
use super::test_support::{node_with, Node};
use crate::store::CallTopology;

/// The entries a leg's ring keeps.
const RING: usize = 512;

/// The driver of the calls, its rings on as the nodes'.
fn driver() -> Driver {
    Driver::new().with_config(|c| c.cdr.message_ring = RING)
}

/// `w0`, its rings on and its record-size cap `cap`, serving the call `reached`
/// states, which `w1` backs up.
async fn serving(reached: &Session<'_>, cap: u64) -> Node {
    let call = reached.call().clone();
    assert_eq!(call.state, CallModelState::Terminating);
    let node = node_with("w0", |c| {
        c.cdr.message_ring = RING;
        c.caps.record_bytes = cap;
        c.max_messages_per_call = 10_000;
        c.max_events_per_call = 10_000;
    })
    .await;
    let placed = Some(CallTopology::new("w0", "w1", 1, 0));
    node.core.router_ctx().state.create(call, placed);
    node
}

/// alice's next `step` on `call`, as it reaches a node.
fn from_alice(call: &mut Session<'_>, step: Step) -> CallEvent {
    call.step(step);
    let (_, raw) = call.texts().last().expect("the step's SIP text");
    let message = CustomParser::new().parse(raw).expect("SIP");
    CallEvent::sip(message, ALICE.parse().expect("an address"))
}

/// The call as `node` holds it once `event` took its turn.
async fn after(node: &Node, call_ref: &str, event: &CallEvent) -> Call {
    let ctx = node.core.router_ctx();
    let mut res = resolve(ctx, event, None);
    process(ctx, event, false, &mut res, None).await;
    ctx.state.peek(call_ref).expect("the call is going away")
}

fn length(call: &Call) -> u64 {
    MsgpackCodec::new().encoded_len(call).expect("the call encodes")
}

/// The rows her ring took, kept or counted as dropped.
fn rows(call: &Call) -> u32 {
    let ring = &call.a_leg.messages;
    u32::try_from(ring.entries.len()).expect("a count") + ring.dropped
}

/// Nor does one end the check of the call's stored record (ADR-0045 item 12):
/// that is a writing turn's.
#[tokio::test(start_paused = true)]
async fn copies_of_an_ack_on_a_call_going_away_are_no_write() {
    let driver = driver();
    let mut call = driver.dial();
    call.run([Step::Answers("b-1", 200), Step::AliceAcks, Step::Sends("b-1", Method::Bye)]);
    let node = serving(&call, 1 << 20).await;
    let logged = node.store.changelog().head();
    let call_ref = call.call().call_ref.clone();
    let fence = node.core.router_ctx().thaw.as_ref().expect("a fence");
    fence.reclaimed(&call_ref);
    for n in 1..=20 {
        let ack = from_alice(&mut call, Step::AliceAcks);
        let held = after(&node, &call_ref, &ack).await;
        assert!(held.message_count >= Some(n), "each counts");
    }
    assert_eq!(node.store.changelog().head(), logged, "none is a write");
    assert!(fence.rechecks(&call_ref), "none ends the check");
}

#[tokio::test(start_paused = true)]
async fn pracks_past_a_rejection_keep_the_record_within_twice_the_cap() {
    let driver = driver();
    let mut call = driver.dial();
    call.run([Step::Answers("b-1", 180), Step::AliceCancels]);
    let cap = length(call.call());
    let node = serving(&call, cap).await;
    let call_ref = call.call().call_ref.clone();
    let mut largest = 0;
    let mut finals = Vec::new();
    for _ in 0..200 {
        let prack = from_alice(&mut call, Step::Sends("a", Method::Prack));
        let held = after(&node, &call_ref, &prack).await;
        largest = largest.max(length(&held));
        assert!(held.answered.starts_with(&finals), "a final kept stays kept");
        finals = held.answered;
    }
    assert!(largest > cap, "past the cap of a live call: {largest} of {cap}");
    assert!(largest <= 2 * cap, "within twice the cap: {largest} of {cap}");
}

/// A request the router answers itself, on the dialog the call is ending, and
/// one a rule answers: the ring counts the rows it has no room for, so the
/// CDR states that its history is short.
#[tokio::test(start_paused = true)]
async fn rows_a_call_going_away_has_no_room_for_count_as_dropped() {
    let driver = driver();
    let hung_up = [Step::Answers("b-1", 200), Step::AliceAcks, Step::Sends("b-1", Method::Bye)];
    let cancelled = [Step::Answers("b-1", 180), Step::AliceCancels];
    for (script, method) in [(&hung_up[..], Method::Info), (&cancelled[..], Method::Prack)] {
        let mut call = driver.dial();
        call.run(script.iter().cloned());
        let node = serving(&call, length(call.call())).await;
        let call_ref = call.call().call_ref.clone();
        let before = rows(call.call());
        for n in 1..=100 {
            let request = from_alice(&mut call, Step::Sends("a", method.clone()));
            let held = after(&node, &call_ref, &request).await;
            assert_eq!(rows(&held), before + 2 * n, "{method} {n}: its row and its answer's");
        }
        let held = node.core.router_ctx().state.peek(&call_ref).expect("the call");
        assert!(held.a_leg.messages.dropped > 0, "{method}: some had no room");
    }
}
