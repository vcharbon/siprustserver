//! A `Put` states whether its record is answered (ADR-0031 D3): what a call's
//! own flush wrote reaches the backup so, on the tail and in the scan of a
//! backup that starts later alike.

use std::net::SocketAddr;
use std::sync::Arc;

use call::{CallModelState, LegState};
use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;

use super::call_bodies_tests::call_in;
use super::test_support::{fast_config, one_peer, supervisor_for, tick, Node};
use crate::metrics::B2buaMetrics;
use crate::store::CallState;

fn addr(n: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9930 + n))
}

#[tokio::test(start_paused = true)]
async fn a_flush_of_an_answered_call_states_it_to_the_backup() {
    let clock = Clock::test_at(0);
    let net = Arc::new(SimulatedReplicationNetwork::with_delay(1));
    let a = Node::spawn("A", addr(1), 1, &net, &clock).await;
    let b = Node::spawn("B", addr(2), 1, &net, &clock).await;
    let state =
        CallState::new("A", B2buaMetrics::new()).with_replication(Arc::new(a.store.clone()));
    let flushed = |id: &str, leg: LegState| {
        let call = call_in("A", "B", &format!("{id}-{leg:?}"), leg, CallModelState::Active);
        state.create_placed(call.clone());
        state.flush(&state.held(&call.call_ref), &call);
        call.call_ref
    };
    let scanned = [LegState::Confirmed, LegState::Early].map(|leg| flushed("scanned", leg));
    let b_sup =
        supervisor_for("B", &b.store, &net, &clock, vec![("A".into(), a.addr)], fast_config());
    b_sup.start(one_peer("A"));
    tick(500).await;
    let sent = [LegState::Confirmed, LegState::Early].map(|leg| flushed("sent", leg));
    tick(500).await;
    for [answered, ringing] in [scanned, sent] {
        assert!(b.store.authority_answered(&answered), "{answered} is stated answered");
        assert!(!b.store.authority_answered(&ringing), "{ringing} is not");
    }
}
