//! The two sides of a hosted lane's system that takes SIP from each side at an
//! address of its own: the caller's side at the lane's ingress, the called
//! side at its `called_side`. The called endpoints of a case are those an
//! attempt of one of its calls lands on and no call places from, as the base
//! binds them at the lane's called end (`@sip/campaign-runner` `cases.ts`
//! `calledOf`); every other endpoint is at the caller's end. Each leg an actor
//! of a called endpoint rides is a leg the system dialled, and sends its own
//! requests to the called side.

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
    /// side a datagram comes from, and where a call dials an endpoint that
    /// also places a call: that endpoint sits at the caller's end, so the
    /// system's leg to it would cross from the called side to an endpoint of
    /// the caller's.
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
        let (dialled, callers) = dials_of(document);
        let placing: Vec<&str> =
            dialled.iter().filter(|e| callers.contains(e.as_str())).map(String::as_str).collect();
        if !placing.is_empty() {
            return Err(Failure::Refused(format!(
                "the system takes SIP on each side at an address of its own, and the case dials \
                 {}, which also place(s) a call and so sit(s) at the caller's end",
                placing.join(", ")
            )));
        }
        Ok(Sides { caller, called, called_endpoints: dialled.into_iter().collect() })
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

/// The endpoints `document`'s calls dial, once each in the order dialled, and
/// those its calls place from.
fn dials_of(document: &PivotV3) -> (Vec<String>, BTreeSet<String>) {
    let endpoint_of_leg = |leg_id: &str| {
        let leg = document.legs.iter().find(|l| l.id == leg_id)?;
        document.actors.iter().find(|a| a.id == leg.actor).map(|a| a.endpoint.clone())
    };
    let callers: BTreeSet<String> =
        document.calls.iter().filter_map(|call| endpoint_of_leg(&call.caller_leg)).collect();
    let mut dialled: Vec<String> = Vec::new();
    for call in &document.calls {
        for attempt in &call.attempts {
            if let Some(endpoint) = endpoint_of_leg(&attempt.leg) {
                if !dialled.contains(&endpoint) {
                    dialled.push(endpoint);
                }
            }
        }
    }
    (dialled, callers)
}

#[cfg(test)]
#[path = "sides_tests.rs"]
mod tests;
