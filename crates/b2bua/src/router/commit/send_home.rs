//! The home an outbound emission of a call leaves from (ADR-0080): a request
//! from the home its top Via states, the address its responses come back to
//! (RFC 3261 §18.1.1); any other emission, and a request whose top Via no home
//! has, from the home its leg lives on.

use call::Call;
use sip_txn::HomeId;

use crate::config::B2buaConfig;
use crate::effects::{OutboundBody, OutboundSipEffect};

/// The home `eff`, an emission of `call`, leaves from under `config`. `None`
/// when no home of the node is its: its leg lives on a home `config` does not
/// name, or, on a node of several homes, the record holds no leg it names.
pub(super) fn home_of(
    config: &B2buaConfig,
    call: &Call,
    eff: &OutboundSipEffect,
) -> Option<HomeId> {
    if let OutboundBody::Request(req) = &eff.body {
        let (host, port) = req.top_via().host_port();
        if let Some(place) = config.home_at(host, port) {
            return Some(HomeId::new(place));
        }
    }
    let leg = eff.leg_id.as_deref().and_then(|leg_id| call::helpers::find_leg(call, leg_id));
    match leg {
        Some(leg) => config.home_index(leg.home.as_deref()).map(HomeId::new),
        None if config.home_count() == 1 => Some(HomeId::FIRST),
        None => None,
    }
}

#[cfg(test)]
#[path = "send_home_tests.rs"]
mod tests;
