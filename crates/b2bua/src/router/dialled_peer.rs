//! Whom a leg this node dialled by address alone is with ([`name`]): where peers
//! are authenticated a leg names its peer from its first request on (ADR-0087).

use b2bua_core::effects::{HandlerResult, OutboundBody};
use sip_txn::HomeId;

use super::RouterCtx;

/// Name on each dialled leg of `result` that states no peer the one its first
/// request goes to: the peer at that request's destination, which an outbound proxy
/// makes another than the address dialled. A leg whose request goes where nobody is
/// expected, or several peers are, stays unnamed: nothing is sent for it, and no
/// peer's message is of it.
pub(super) fn name(ctx: &RouterCtx, result: &mut HandlerResult) {
    if !ctx.txn.authenticates_peers() {
        return;
    }
    let requests = result
        .effects
        .outbound
        .iter()
        .filter(|eff| matches!(eff.body, OutboundBody::Request(_)) && eff.leg_id.is_some());
    for eff in requests {
        let is_its = |leg: &&mut call::Leg| Some(&leg.leg_id) == eff.leg_id.as_ref();
        let Some(leg) = result.call.b_legs.iter_mut().find(is_its) else { continue };
        if leg.peer.is_some() {
            continue;
        }
        let home = ctx.config.home_index(leg.home.as_deref()).map(HomeId::new);
        let address = sip_net::ip_socket_addr(&eff.destination.0, eff.destination.1);
        let peer = address.zip(home).and_then(|(address, home)| ctx.txn.peer_at(address, home));
        leg.peer = peer.map(|name| name.to_string());
    }
}
