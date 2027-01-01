//! The two sides of a hosted lane's system that takes SIP from each side at an
//! address of its own: the caller's side at the lane's ingress, the called
//! side at its `called_side`. An endpoint sits at one end for the whole case,
//! whoever dials it: the called end where a call dials it before it places
//! any, in the order of the document's calls, else the caller's. Each leg an
//! actor of an endpoint at the called end rides sends its own requests to the
//! called side.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use pivot_schema::PivotV3;

use crate::Failure;

/// Where a two-sided system takes SIP, and which of a case's endpoints sit at
/// its called end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sides {
    /// Where the system takes SIP from the caller's side: the lane's ingress.
    pub caller: SocketAddr,
    /// Where the system takes SIP from the called side.
    pub called: SocketAddr,
    /// The endpoints at the called end, by id.
    pub called_endpoints: BTreeSet<String>,
}

impl Sides {
    /// The sides of `document`'s run on a system at `caller` and `called`.
    /// Refused where either side is the unspecified address, which names no
    /// side a datagram comes from.
    pub fn of(
        document: &PivotV3,
        caller: SocketAddr,
        called: SocketAddr,
    ) -> Result<Sides, Failure> {
        if let Some(side) = [caller, called].into_iter().find(|side| side.ip().is_unspecified()) {
            return Err(Failure::Refused(format!(
                "the system takes SIP on each side at an address of its own, and {side} is \
                 unspecified: each side names the address its datagrams come from"
            )));
        }
        Ok(Sides { caller, called, called_endpoints: called_end_of(document) })
    }

    /// Leg id → the called side, for every leg of `document` an actor of a
    /// called endpoint rides.
    pub fn leg_route_targets(&self, document: &PivotV3) -> BTreeMap<String, SocketAddr> {
        let endpoint_of: BTreeMap<&str, &str> =
            document.actors.iter().map(|a| (a.id.as_str(), a.endpoint.as_str())).collect();
        document
            .legs
            .iter()
            .filter(|leg| {
                endpoint_of
                    .get(leg.actor.as_str())
                    .is_some_and(|e| self.called_endpoints.contains(*e))
            })
            .map(|leg| (leg.id.clone(), self.called))
            .collect()
    }

    /// Where the system takes SIP from the side endpoint `endpoint` sits on.
    pub fn side_of(&self, endpoint: &str) -> SocketAddr {
        if self.called_endpoints.contains(endpoint) {
            self.called
        } else {
            self.caller
        }
    }
}

/// The endpoints a call of `document` dials before they place any.
pub(super) fn called_end_of(document: &PivotV3) -> BTreeSet<String> {
    let endpoint_of_leg = |leg_id: &str| {
        let leg = document.legs.iter().find(|l| l.id == leg_id)?;
        document.actors.iter().find(|a| a.id == leg.actor).map(|a| a.endpoint.clone())
    };
    let mut callers = BTreeSet::new();
    let mut called = BTreeSet::new();
    for call in &document.calls {
        let caller = endpoint_of_leg(&call.caller_leg);
        callers.extend(caller.filter(|endpoint| !called.contains(endpoint)));
        let dialled = call.attempts.iter().filter_map(|attempt| endpoint_of_leg(&attempt.leg));
        called.extend(dialled.filter(|endpoint| !callers.contains(endpoint)));
    }
    called
}

#[cfg(test)]
#[path = "sides_tests.rs"]
mod tests;
