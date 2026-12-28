//! The two views of one run's recorded events the failover audit judges, and
//! which rule reads which.

use std::collections::HashSet;

use layer_harness::Stamped;
use sip_net_testkit::{cross_audit_event, SignalingNetworkEvent};

/// The rules decided on one message, or one transaction, at the node that
/// sent it: a call served by several nodes leaves each of them judgeable.
const AT_EVERY_NODE: [&str; 3] =
    ["response-destination", "rport-echo", "update-491-without-a-body"];

/// The rules that compare two messages of one transaction, which the worker
/// that takes a call over continues: they read the workers as one sender.
const ACROSS_WORKERS: [&str; 2] = ["ack-preserves-invite-route", "rung-byte-identical"];

/// Whether `rule` is judged at every node, the binds a harness scopes out
/// included.
pub(super) fn at_every_node(rule: &str) -> bool {
    AT_EVERY_NODE.contains(&rule)
}

/// Whether `rule` is judged at every node, all the workers one sender.
pub(super) fn across_workers(rule: &str) -> bool {
    ACROSS_WORKERS.contains(&rule)
}

/// The events one audit judges.
pub struct AuditedEvents {
    /// Every bind's.
    pub(super) every_node: Vec<Stamped<SignalingNetworkEvent>>,
    /// Every bind's, those of the workers under the first worker's name.
    pub(super) one_worker: Vec<Stamped<SignalingNetworkEvent>>,
    /// Those of the binds not in `scoped_out`.
    pub(super) endpoints: Vec<Stamped<SignalingNetworkEvent>>,
    /// The binds that see only part of a dialog.
    pub(super) scoped_out: HashSet<String>,
}

impl AuditedEvents {
    /// The audited events of `recorded`, the binds of `scoped_out` judged only
    /// by the rules decided at one node, or across the binds of `workers`.
    pub fn of(
        recorded: Vec<Stamped<SignalingNetworkEvent>>,
        scoped_out: HashSet<String>,
        workers: &[String],
    ) -> AuditedEvents {
        let every_node: Vec<_> =
            recorded.into_iter().filter(|s| cross_audit_event(&s.event)).collect();
        let one_worker = every_node.iter().cloned().map(|s| under_one_name(s, workers)).collect();
        let endpoints = every_node
            .iter()
            .filter(|s| !scoped_out.contains(s.event.bind_key()))
            .cloned()
            .collect();
        AuditedEvents { every_node, one_worker, endpoints, scoped_out }
    }
}

/// `stamped`, its bind named as the first of `workers` when it is one of them, or a
/// link of one, whose label it keeps.
fn under_one_name(
    mut stamped: Stamped<SignalingNetworkEvent>,
    workers: &[String],
) -> Stamped<SignalingNetworkEvent> {
    let key = stamped.event.bind_key().clone();
    let (address, label) = key.split_at(key.find('#').unwrap_or(key.len()));
    if workers.iter().any(|worker| worker == address) {
        stamped.event.rename_bind(&format!("{}{label}", workers[0]));
    }
    stamped
}
