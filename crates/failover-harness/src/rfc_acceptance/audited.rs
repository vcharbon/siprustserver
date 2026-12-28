//! The two views of one run's recorded events the failover audit judges, and
//! which rule reads which.

use std::collections::HashSet;

use layer_harness::Stamped;
use sip_net_testkit::{cross_audit_event, SignalingNetworkEvent};

/// The rules decided on one message, or one transaction, at the node that
/// sent it: a call served by several nodes leaves each of them judgeable.
const AT_EVERY_NODE: [&str; 5] = [
    "response-destination",
    "rport-echo",
    "update-491-without-a-body",
    "ack-preserves-invite-route",
    "rung-byte-identical",
];

/// Whether `rule` is judged at every node, the binds a harness scopes out
/// included.
pub(super) fn at_every_node(rule: &str) -> bool {
    AT_EVERY_NODE.contains(&rule)
}

/// The events one audit judges.
pub struct AuditedEvents {
    /// Every bind's.
    pub(super) every_node: Vec<Stamped<SignalingNetworkEvent>>,
    /// Those of the binds not in `scoped_out`.
    pub(super) endpoints: Vec<Stamped<SignalingNetworkEvent>>,
    /// The binds that see only part of a dialog.
    pub(super) scoped_out: HashSet<String>,
}

impl AuditedEvents {
    /// The audited events of `recorded`, the binds of `scoped_out` judged only
    /// by the rules decided at one node.
    pub fn of(
        recorded: Vec<Stamped<SignalingNetworkEvent>>,
        scoped_out: HashSet<String>,
    ) -> AuditedEvents {
        let every_node: Vec<_> =
            recorded.into_iter().filter(|s| cross_audit_event(&s.event)).collect();
        let endpoints = every_node
            .iter()
            .filter(|s| !scoped_out.contains(s.event.bind_key()))
            .cloned()
            .collect();
        AuditedEvents { every_node, endpoints, scoped_out }
    }
}
