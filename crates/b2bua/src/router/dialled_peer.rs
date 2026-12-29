//! Whom a leg this node dialled by address alone is with ([`name`]), and where a leg's
//! peer was last heard ([`note_heard`]): where peers are authenticated a leg names its
//! peer from its first request on (ADR-0087).

use b2bua_core::effects::{HandlerResult, OutboundBody};
use b2bua_sdk::event::CallEvent;
use call::Call;
use sip_net::stream::PeerName;
use sip_net::PeerAt;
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
        leg.peer = peer.map(|name| Box::new(call::LegPeer::named(name.as_str())));
    }
}

/// The authenticated peer that sent `event`, and where it wrote from, if any did.
pub(super) fn sender_of(event: &CallEvent) -> Option<PeerAt> {
    let CallEvent::Sip { peer: Some(name), wrote_from, .. } = event else { return None };
    Some(PeerAt { name: PeerName::new(name).ok()?, last_at: Some(*wrote_from), or_on: Vec::new() })
}

/// Record where the peer of the leg `leg_id` of `call` wrote `event` from, a message of
/// that leg: of the boxes that may prove its name, the one the leg is with now.
pub(super) fn note_heard(call: &mut Call, event: &CallEvent, leg_id: &str) {
    let CallEvent::Sip { wrote_from, peer: Some(sender), .. } = event else { return };
    let leg = if call.a_leg.leg_id == leg_id {
        Some(&mut call.a_leg)
    } else {
        call.b_legs.iter_mut().find(|leg| leg.leg_id == leg_id)
    };
    let peer = leg.and_then(|leg| leg.peer.as_mut());
    if let Some(peer) = peer.filter(|peer| *peer.name == **sender) {
        peer.last_at = Some(*wrote_from);
    }
}
