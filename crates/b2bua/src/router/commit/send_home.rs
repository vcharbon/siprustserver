//! The home an outbound emission of a call leaves from (ADR-0080): a request
//! from the home its top Via states, the address its responses come back to
//! (RFC 3261 §18.1.1), its leg's where several state that one; a response, and a copy of
//! one, from the home its request came in on; and a request whose top Via no home has,
//! from the home its leg lives on.

use std::net::SocketAddr;

use call::Call;
use sip_message::{read_stored, SipMessage, SipResponse};
use sip_net::stream::{PeerName, TrustZone};
use sip_net::PeerAt;
use sip_txn::{HomeId, NextHop};

use crate::config::B2buaConfig;
use crate::effects::{OutboundBody, OutboundSipEffect};
use crate::router::cannot_leave::CannotLeave;

/// The home `eff`, an emission of `call`, leaves from under `config`. `None`
/// when no home of the node is its: its leg lives on a home `config` does not
/// name, or, on a node of several homes, the record holds no leg it names.
pub(super) fn home_of(
    config: &B2buaConfig,
    call: &Call,
    eff: &OutboundSipEffect,
) -> Option<HomeId> {
    let leg = eff.leg_id.as_deref().and_then(|leg_id| call::helpers::find_leg(call, leg_id));
    if let OutboundBody::Request(req) = &eff.body {
        let own = leg.map(|leg| leg.home.as_deref());
        let own = own.filter(|home| config.is_home_stated_by(*home, req.top_via()));
        let place = own.and_then(|home| config.home_index(home));
        if let Some(place) = place.or_else(|| config.home_stated_by(req.top_via())) {
            return Some(HomeId::new(place));
        }
    }
    match leg {
        Some(leg) => {
            let its_own = leg.came_elsewhere.is_empty();
            let branch = if its_own { None } else { answered_branch(&eff.body) };
            config.home_index(leg.home_of(branch.as_deref())).map(HomeId::new)
        }
        None if config.home_count() == 1 => Some(HomeId::FIRST),
        None => None,
    }
}

/// The top-Via branch of the response `body` is, or is a copy of.
fn answered_branch(body: &OutboundBody) -> Option<String> {
    let of = |resp: &SipResponse| resp.top_via().branch().map(str::to_string);
    match body {
        OutboundBody::Request(_) => None,
        OutboundBody::Response(resp) => of(resp),
        OutboundBody::Datagram(copy) => match read_stored(copy.wire().0).ok()? {
            SipMessage::Response(resp) => of(&resp),
            SipMessage::Request(_) => None,
        },
    }
}

/// Where `eff`, an emission of `call`, goes. For a leg that names its peer it goes
/// to that peer whatever the address, the box of it that last wrote on the leg first:
/// an address that is no IP literal, a name or nothing, gives way to where that one
/// wrote from, else to where the leg's first message came from or went to, else
/// to where the peer is `connected` from now. Refused where there is no address, or
/// the leg names what is no peer's name.
pub(super) fn hop_of(
    call: &Call,
    eff: &OutboundSipEffect,
    connected: impl FnOnce(&PeerName) -> Option<SocketAddr>,
) -> Result<NextHop, CannotLeave> {
    let address = sip_net::ip_socket_addr(&eff.destination.0, eff.destination.1);
    let leg = eff.leg_id.as_deref().and_then(|leg_id| call::helpers::find_leg(call, leg_id));
    let named = leg.and_then(|leg| Some((leg, leg.peer.as_ref()?)));
    let Some((leg, peer)) = named else {
        let zone = leg.and_then(|leg| leg.zone.as_deref()).map(TrustZone::new).transpose();
        let zone = zone.map_err(|_| CannotLeave::Unaddressable)?;
        let hop = |address| NextHop { address, peer: None, zone };
        return address.map(hop).ok_or(CannotLeave::Unaddressable);
    };
    let last_at = peer.last_at;
    let name = PeerName::new(&peer.name).map_err(|_| CannotLeave::Unaddressable)?;
    let first = || sip_net::ip_socket_addr(&leg.source.address, leg.source.port);
    let address = address.or(last_at).or_else(first).or_else(|| connected(&name));
    let address = address.ok_or(CannotLeave::NotConnected)?;
    Ok(NextHop { address, peer: Some(PeerAt { name, last_at, or_on: Vec::new() }), zone: None })
}

#[cfg(test)]
#[path = "send_home_tests.rs"]
mod tests;
