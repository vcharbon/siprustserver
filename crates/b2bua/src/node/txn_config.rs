//! The worker's transaction-layer tunables.

use std::sync::Arc;

use std::sync::atomic::AtomicBool;

use sip_txn::{
    BoundPassed, CallIdBudget, DeferredBound, IdGen, NewCallGate, OnBound, TransactionConfig,
};

use crate::admission::Refusals;
use crate::config::B2buaConfig;

/// The bound of the worker's transaction event queue: room for a new-INVITE
/// burst beside the in-dialog traffic of established calls, whose keepalive
/// responses a full queue would drop.
pub use crate::config::EVENT_QUEUE_CAPACITY;

/// The worker's inbound UDP queue bound as the transaction layer reads it:
/// it sizes the event queue at four times its value.
const UDP_QUEUE_MAX: usize = EVENT_QUEUE_CAPACITY / 4;

/// The bound of the keepalive lane: the out-of-dialog OPTIONS signed with the
/// cluster key the proxies' probes and dead notices send, which the router
/// takes ahead of the event queue.
const KEEPALIVE_LANE: usize = 64;

/// The bound of the unattributed lane: the requests that name no call, which
/// the router takes after every other source. A request of a call whose
/// Request-URI an element rewrote waits there until the router has no other
/// work; past the bound, a flood of them is shed by the transaction layer,
/// before any transaction exists (ADR-0050 §13).
const UNATTRIBUTED_LANE: usize = 1024;

/// The transaction layer's tunables for this worker: its event queue, the
/// deployment's INVITE bounds and CANCEL policy, the worker's shared
/// `refusals`, the ceilings on the deferred backlog
/// ([`crate::admission::deferred_bound`]) unless `ceilings` sets its own,
/// no transaction for an out-of-dialog OPTIONS, which rides the keepalive
/// lane, the unattributed lane for the requests that name no call, every
/// Call-ID's message
/// budget (ADR-0063 §3, a trip ending the calls holding it), and the switch
/// on new calls the
/// event-queue gate sets (ADR-0037 item 11), which is `refusals`' own
/// ([`Refusals::gate_refusing`]), returned with them.
pub(super) fn txn_config(
    config: &B2buaConfig,
    id_gen: &Arc<IdGen>,
    refusals: &Refusals,
    ceilings: Option<DeferredBound>,
    write_path: &crate::repl::WritePath,
    probe: &crate::turn_probe::TurnProbes,
) -> (TransactionConfig, Arc<AtomicBool>) {
    let switch = refusals.gate_refusing().clone();
    let mut txn_config = TransactionConfig {
        udp_queue_max: UDP_QUEUE_MAX,
        id_gen: id_gen.clone(),
        // The deployment's initial-INVITE bound (default 158 s):
        // `config.validate()` keeps `setup_timeout_ms` strictly below
        // it, so the rules path always gives up before the txn layer.
        invite_initial_timeout_ms: config.invite_txn_timeout_ms(),
        // The TU's first-response deadline on an initial INVITE
        // (ADR-0044; default Timer B, which arms nothing).
        invite_first_response_timeout_ms: config.invite_first_response_timeout_ms(),
        // ADR-0070
        trying_bound_ms: sip_txn::timers::TRYING_BOUND,
        consumer_arms_initial_trying: true,
        // The ACK of a callee's non-2xx final is the router's to release with
        // the turn that took the final (ADR-0055 §3); the layer sends it at
        // the write path's ACK bound otherwise.
        ack_bound_ms: u64::try_from(write_path.ack_bound.as_millis()).unwrap_or(u64::MAX),
        // The answers to a CANCEL likewise, with the turn that took it.
        cancel_bound_ms: u64::try_from(write_path.cancel_bound.as_millis()).unwrap_or(u64::MAX),
        consumer_ends_cancelled_reinvite: true,
        // A probe hears of what left at its bound, before its turn's write.
        on_bound: probe.installed().then(|| bound_report(probe, &config.self_ordinal)),
        strict_to_tag: true,
        deferred_bound: None,
        invite_refusals: Some(refusals.memo().clone()),
        // A new normal INVITE is refused on arrival while the event-queue gate
        // refuses, ahead of the queue it would wait in, or once the queue's
        // oldest event has waited what would trip the gate at a single reading:
        // a router held in one turn writes no refusal (ADR-0037 item 11).
        new_call_gate: Some(
            NewCallGate::new(switch.clone(), crate::admission::class_of)
                .refusing_at_age(config.event_queue_gate.refuse_at_age()),
        ),
        stateless_options: true,
        // The router takes a probe ahead of the queued events (ADR-0050 §2).
        keepalive_lane: Some(KEEPALIVE_LANE),
        keepalive_key: config.cluster_key.clone(),
        unattributed_lane: Some(UNATTRIBUTED_LANE),
        // ADR-0085 §5
        stream_events: Some(config.event_queue_gate.connection_depth()),
        stream_refuse_events: Some(config.event_queue_gate.connection_refuse_depth()),
        // What the layer builds itself leaves for the front proxy, as every
        // other request of a worker behind one does. Its address is an IP
        // literal (the runner's `B2BUA_OUTBOUND_PROXY`).
        first_hop: config
            .front
            .outbound_proxy()
            .and_then(|(host, port)| sip_net::ip_socket_addr(host, *port)),
        call_id_budget: Some(CallIdBudget {
            messages: config.max_messages_per_call_id,
            entries: CallIdBudget::ENTRIES,
        }),
        traffic: Arc::default(),
    };
    debug_assert_eq!(txn_config.event_capacity(), EVENT_QUEUE_CAPACITY);
    txn_config.deferred_bound = Some(
        ceilings.unwrap_or_else(|| crate::admission::deferred_bound(txn_config.event_capacity())),
    );
    (txn_config, switch)
}

/// The report to `probe` of held messages that left at their bound on
/// `node`, by the call their transaction names: the one a request of it
/// carried, else the call `node` derives from the caller's leg, as it does
/// for a new INVITE; `None` when the transaction is gone.
fn bound_report(probe: &crate::turn_probe::TurnProbes, node: &str) -> OnBound {
    let (probe, node) = (probe.clone(), node.to_string());
    Arc::new(move |held: BoundPassed<'_>| {
        let derived = match (held.call_ref, held.call_id, held.from_tag) {
            (None, Some(call_id), Some(from_tag)) => {
                Some(call::derive_call_ref(&node, call_id, from_tag))
            }
            _ => None,
        };
        probe.bound_passed(&node, held.call_ref.or(derived.as_deref()));
    })
}

/// The `hostport` the worker's first home is advertised as: its SIP identity,
/// which names it in a Warning, never a wildcard bind address.
pub(super) fn advertised(config: &B2buaConfig) -> String {
    hostport(&config.sip_local_ip, config.sip_local_port)
}

/// The `hostport` the worker's home at `index` is advertised as: the address
/// its legs state, the first home's [`advertised`].
pub(super) fn advertised_on(config: &B2buaConfig, index: u8) -> String {
    let (host, port) = config.home_address(config.home_name(index));
    hostport(host, port)
}

/// `host:port`, an IPv6 literal host in brackets (RFC 3261 §25.1 `hostport`).
fn hostport(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Connections are slowed, and their own new calls refused, before their
    /// events reach the depth that refuses every caller (ADR-0085 §5).
    #[test]
    fn the_events_of_connections_never_reach_the_depth_that_refuses_every_caller() {
        let config = B2buaConfig::default();
        let (path, probes) = (Default::default(), Default::default());
        let ids = Arc::new(IdGen::seeded(1));
        let (layer, _) = txn_config(&config, &ids, &Refusals::new(16, &ids), None, &path, &probes);
        let share = layer.stream_events.expect("a share is stated");
        let refused = layer.stream_refuse_events.expect("a refusal is stated");
        assert_eq!((refused, share), (192, 256));
        assert!(share < config.event_queue_gate.refuse_depth);
    }
}
