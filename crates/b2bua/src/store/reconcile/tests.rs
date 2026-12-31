use std::net::SocketAddr;

use call::Call;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

use super::*;
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::metrics::B2buaMetrics;
use crate::store::LOCK_RECOVERIES;

fn call(call_ref: &str, call_id: &str) -> Call {
    let raw = format!(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bK-reconcile\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@192.0.2.9:5060>\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let SipMessage::Request(req) = CustomParser::new().parse(raw.as_bytes()).unwrap() else {
        panic!("expected a request")
    };
    let cfg = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let src = SocketAddr::from(([192, 0, 2, 9], 5060));
    let mut call = build_initial_call(&req, src, &cfg, &mut sip_ids::TurnIds::fixed(1), 0);
    call.call_ref = call_ref.into();
    call
}

fn state() -> CallState {
    CallState::new("w0", B2buaMetrics::new())
}

#[test]
fn a_whole_store_needs_no_correction() {
    let state = state();
    state.create_placed(call("a", "a@192.0.2.9"));
    state.create_placed(call("b", "b@192.0.2.9"));
    assert!(state.reconcile(7).is_clean());
    assert_eq!(state.touched_count(), 2);
}

/// An insert a panic cut after the call landed but before its stamp: the
/// next pass stamps it at the pass's instant.
#[test]
fn a_call_with_no_stamp_is_stamped_by_the_next_pass() {
    let state = state();
    state.create_placed(call("a", "a@192.0.2.9"));
    state.cut_stamp("a");
    assert_eq!(state.last_touched("a"), None);

    let fixed = state.reconcile(42);
    assert_eq!(fixed, Reconciled { missing_stamps: 1, ..Reconciled::default() });
    assert_eq!(state.last_touched("a"), Some(42));
    assert!(state.reconcile(43).is_clean(), "the store is whole again");
}

/// A removal clears the call's takeover mark with it.
#[test]
fn a_removed_call_leaves_no_takeover_mark() {
    let state = state();
    state.create_placed(call("a", "a@192.0.2.9"));
    state.mark_takeover("a");
    state.remove("a");
    assert!(!state.is_takeover("a"));
    assert!(state.reconcile(5).is_clean());
}

/// A takeover mark whose call a cut removal left gone is dropped by the next
/// pass and counted, another call's untouched.
#[test]
fn a_takeover_mark_of_a_gone_call_is_dropped_by_the_next_pass() {
    let state = state();
    state.create_placed(call("a", "a@192.0.2.9"));
    state.create_placed(call("b", "b@192.0.2.9"));
    state.mark_takeover("a");
    state.mark_takeover("b");
    state.cut_call("a");

    let fixed = state.reconcile(6);
    assert_eq!(fixed.orphan_takeover, 1, "{fixed:?}");
    assert!(!state.is_takeover("a"), "the orphan mark is dropped");
    assert!(state.is_takeover("b"), "a resident call's mark stays");
    assert!(state.reconcile(7).is_clean(), "the store is whole again");
}

/// A removal a panic cut after the call left its envelope: the next pass
/// drops it with the call's other entries.
#[test]
fn the_envelope_of_a_call_that_is_gone_is_dropped() {
    let state = state();
    let topology = Some(crate::store::CallTopology::new("w0", "w1", 1, 0));
    state.create(call("a", "a@192.0.2.9"), topology.clone());
    state.create(call("b", "b@192.0.2.9"), topology);
    state.cut_call("a");

    let fixed = state.reconcile(9);
    assert_eq!(fixed.orphan_envelopes, 1, "{fixed:?}");
    assert!(state.locked().topologies.get("a").is_none(), "a's envelope is dropped");
    assert!(state.topology("b").is_some(), "a resident call's envelope stays");
    assert!(state.reconcile(10).is_clean(), "the store is whole again");
}

/// A call not resident is never marked: no write would clear the mark.
#[test]
fn a_call_that_is_gone_takes_no_takeover_mark() {
    let state = state();
    state.create_placed(call("a", "a@192.0.2.9"));
    state.remove("a");
    state.mark_takeover("a");
    assert!(!state.is_takeover("a"));
}

/// A panic under the call map's lock leaves the store usable: the lock is
/// taken as it stands and the recovery is counted under its name.
#[test]
fn a_poisoned_call_map_lock_is_recovered_and_counted() {
    let state = state();
    state.create_placed(call("a", "a@192.0.2.9"));
    let before = LOCK_RECOVERIES.count(super::super::poison::CALL_STORE);
    let poisoner = state.clone();
    let _ = std::thread::spawn(move || {
        let _held = poisoner.locked();
        panic!("expected: a panic under the call map's lock");
    })
    .join();

    assert!(state.contains("a"), "the store answers after the panic");
    state.create_placed(call("b", "b@192.0.2.9"));
    assert_eq!(state.active_count(), 2);
    assert_eq!(LOCK_RECOVERIES.count(super::super::poison::CALL_STORE) - before, 1);
}
