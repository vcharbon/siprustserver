//! A request the router answers itself on a call going away (ADR-0057): it
//! draws its answer and counts, and costs the calls beside it nothing. The
//! ring keeps it while the record stays within twice the record-size cap, and
//! what it leaves is written with the call's next write, none of its own.

use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState, DialogState, EndingBy, MsgpackCodec};
use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;

use super::process::process;
use super::resolve::resolve;
use super::test_support::{answered, node_with, src, Node};
use crate::config::Cap;
use crate::store::CallTopology;

/// The record-size cap of the nodes.
const RECORD_CAP: u64 = 256 << 10;

/// The tag of alice's dialog.
const OURS: &str = "b2b-tag";

/// `w0`, its rings on, serving an answered call `w1` backs up that is going
/// away: alice was sent its BYE.
async fn going_away() -> (Node, Call) {
    let node = node_with("w0", |c| {
        c.cdr.message_ring = 64;
        c.caps.record_bytes = RECORD_CAP;
    })
    .await;
    let mut call = answered("w0", "w1", "going-away");
    call.a_leg.dialogs.confirmed_mut().expect("her dialog").state =
        DialogState::Ending(EndingBy::Bye);
    call.state = CallModelState::Terminating;
    let placed = Some(CallTopology::new("w0", "w1", 1, 0));
    node.core.router_ctx().state.create(call.clone(), placed);
    (node, call)
}

/// alice's INFO numbered `cseq` on `call` under the To-tag `tag`.
fn info(call: &Call, cseq: u32, tag: &str) -> CallEvent {
    let raw = format!(
        "INFO sip:b2bua@127.0.0.2:5080 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-info.{cseq}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\n\
         To: <sip:bob@example.com>;tag={tag}\r\n\
         Call-ID: {}\r\n\
         CSeq: {cseq} INFO\r\n\
         Content-Length: 0\r\n\r\n",
        call.a_leg.call_id
    );
    CallEvent::sip(CustomParser::new().parse(raw.as_bytes()).expect("SIP"), src())
}

/// The call as `node` holds it once `event` took its turn.
async fn after(node: &Node, call: &Call, event: &CallEvent) -> Call {
    let ctx = node.core.router_ctx();
    let mut res = resolve(ctx, event, None);
    process(ctx, event, false, &mut res, None).await;
    ctx.state.peek(&call.call_ref).expect("the call is going away")
}

fn length(call: &Call) -> u64 {
    MsgpackCodec::new().encoded_len(call).expect("the call encodes")
}

#[tokio::test(start_paused = true)]
async fn requests_refused_on_a_call_going_away_fill_its_ring_to_twice_the_cap_and_all_count() {
    let (node, call) = going_away().await;
    let mut sizes = Vec::new();
    for n in 0..30 {
        let tag = format!("{n}-{}", "t".repeat(30_000));
        let held = after(&node, &call, &info(&call, 2 + n, &tag)).await;
        assert_eq!(held.message_count, Some(i64::from(n) + 2), "each counts");
        sizes.push(length(&held));
    }
    let largest = sizes.iter().max().copied().unwrap_or(0);
    assert!(largest > RECORD_CAP, "past the cap of a live call: {sizes:?}");
    assert!(largest <= 2 * RECORD_CAP, "within twice the cap: {sizes:?}");
    assert_eq!(node.metrics.cap_trips_of(Cap::RecordBytes), 0, "no turn fails for them");
}

#[tokio::test(start_paused = true)]
async fn requests_taken_in_order_on_a_dialog_being_ended_are_written_with_the_next_write() {
    let (node, call) = going_away().await;
    let logged = node.store.changelog().head();
    for cseq in 2..12 {
        let held = after(&node, &call, &info(&call, cseq, OURS)).await;
        let dialog = held.a_leg.dialogs.iter().next().expect("her dialog");
        assert_eq!(dialog.peer_cseq, Some(i64::from(cseq)), "taken in order");
    }
    assert_eq!(node.store.changelog().head(), logged, "none is a write of its own");
}
