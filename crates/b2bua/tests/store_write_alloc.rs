// Own binary (ADR-0030 X2): installs the global allocation counter.
//! What one write of the call map allocates, once its buffers are grown: every
//! call writes it at each of its turns, under the lock every other call takes.
//!
//! Run with output:
//! `cargo test -p b2bua --test store_write_alloc -- --nocapture`.

use std::net::SocketAddr;
use std::sync::Arc;

use alloc_counter::{events_on_this_thread, CountingAlloc};
use b2bua::config::B2buaConfig;
use b2bua::initial_invite::build_initial_call;
use b2bua::metrics::B2buaMetrics;
use b2bua::store::{CallState, CallTopology};
use call::{Call, OutboundInvite, RequestRecord};
use futures_util::FutureExt;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// Writes per measured region: the growth of a table over them stays under one
/// allocation a write.
const ITERS: usize = 1000;

const WIRE: &[u8] = b"INVITE sip:bob@example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-alloc\r\n\
Max-Forwards: 70\r\n\
From: <sip:alice@example.com>;tag=alicetag\r\n\
To: <sip:bob@example.com>\r\n\
Call-ID: store-write@10.0.0.9\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:alice@10.0.0.9:5060>\r\n\
Content-Length: 0\r\n\r\n";

/// A call of two legs, the outgoing one on Call-ID `b_call_id`.
fn call(b_call_id: &str) -> Call {
    let SipMessage::Request(invite) = CustomParser::new().parse(WIRE).expect("the INVITE parses")
    else {
        panic!("expected a request")
    };
    let src = SocketAddr::from(([10, 0, 0, 9], 5060));
    let mut ids = sip_ids::TurnIds::fixed(1);
    let mut call = build_initial_call(&invite, src, &B2buaConfig::default(), &mut ids, 0);
    let mut b = call.a_leg.clone();
    b.leg_id = "b-1".into();
    b.call_id = b_call_id.into();
    b.invite = Some(RequestRecord::dialled(1, None, OutboundInvite::new("btag", 0)));
    call::helpers::add_b_leg(&mut call, b);
    call
}

fn envelope() -> Option<CallTopology> {
    Some(CallTopology::new("w0", "w1", 1, 0))
}

/// The allocations of one write, over [`ITERS`] of them on `items`, after as
/// many that grow the tables.
fn per_write<T>(mut items: impl FnMut() -> Vec<T>, mut write: impl FnMut(T)) -> usize {
    items().into_iter().for_each(&mut write);
    let measured = items();
    let ((), events) = events_on_this_thread(|| measured.into_iter().for_each(&mut write));
    events / ITERS
}

#[test]
fn a_write_of_the_call_map_allocates_no_more_than_its_entries() {
    let state = CallState::new("w0", B2buaMetrics::new());
    let (one, other) = (Arc::new(call("b1@10.0.0.9")), Arc::new(call("b2@10.0.0.9")));

    let born = || (0..ITERS).map(|_| (Call::clone(&one), envelope())).collect();
    let life = per_write(born, |(call, envelope)| {
        let call_ref = state.create(call, envelope);
        state.drop_local(&call_ref);
    });

    let guard = state.lock(&one.call_ref).now_or_never().expect("free");
    state.create(Call::clone(&one), envelope());
    let same = per_write(|| vec![one.clone(); ITERS], |call| state.update(&guard, call));
    let moved = || [other.clone(), one.clone()].into_iter().cycle().take(ITERS).collect();
    let moved = per_write(moved, |call| state.update(&guard, call));

    println!("create and remove {life}, update {same}, update under other keys {moved}");
    assert!(life <= 19, "create and remove: {life}");
    assert!(same <= 4, "update: {same}");
    assert!(moved <= 11, "update under other keys: {moved}");
}
