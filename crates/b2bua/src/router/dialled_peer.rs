//! Whom a leg this node dialled by address alone is with ([`name`]), and where a leg's
//! peer was last heard ([`note_heard`]): where peers are authenticated a leg names its
//! peer from its first request on (ADR-0087). Where they are not and the host tells trust
//! zones apart, the zone of a leg this node dialled is that of the first response one of
//! its transactions takes, and nothing else of the leg is taken before ([`is_unheard`]).

use std::sync::Arc;

use b2bua_core::effects::{HandlerResult, OutboundBody};
use b2bua_sdk::event::CallEvent;
use call::Call;
use sip_message::{Method, SipMessage};
use sip_net::stream::PeerName;
use sip_net::PeerAt;
use sip_txn::HomeId;

use super::materialise::{reoffer_trigger, Offered};
use super::resolve::Resolution;
use super::RouterCtx;
use crate::config::B2buaConfig;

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

/// Whether the turn of `event` on `call` takes it: it is of who a leg here is with, whom
/// the leg `res` names now knows better.
pub(super) async fn is_heard(
    ctx: &Arc<RouterCtx>,
    call: &mut Call,
    heard: (&CallEvent, bool),
    res: &Resolution,
) -> bool {
    !super::wrong_home::refused_in_turn(ctx, heard, res, call).await
        && hears(ctx, call, heard, &res.source_leg_id).await
}

/// Records what `event`, of the leg `leg_id` of `call`, tells of its peer ([`note_heard`]).
/// `false` where it is not that callee's for all this turn knows ([`is_unheard`]): it is
/// the layer's then, whose transactions a materialisation may have rebuilt since it
/// arrived, and dropped where none takes it.
async fn hears(
    ctx: &Arc<RouterCtx>,
    call: &mut Call,
    heard: (&CallEvent, bool),
    leg_id: &str,
) -> bool {
    if !is_unheard(call, heard, leg_id) {
        note_heard(&ctx.config, call, heard, leg_id);
        return true;
    }
    if let Offered::Turn(_) = Box::pin(reoffer_trigger(ctx, call.clone(), heard.0, false)).await {
        super::wrong_home::count_answer_of_another(ctx, heard.0);
    }
    false
}

/// Record where the peer of the leg `leg_id` of `call` wrote `event` from, a message of
/// that leg: of the boxes that may prove its name, the one the leg is with now. The
/// first response a client transaction of the leg took, `matched_client_txn`, tells the
/// trust zone it is with from then on. A request that came in on another home than the
/// leg's, one of its realm, is noted with it.
fn note_heard(
    config: &B2buaConfig,
    call: &mut Call,
    (event, matched_client_txn): (&CallEvent, bool),
    leg_id: &str,
) {
    let CallEvent::Sip { message, home, wrote_from, peer, zone, .. } = event else { return };
    let leg = if call.a_leg.leg_id == leg_id {
        Some(&mut call.a_leg)
    } else {
        call.b_legs.iter_mut().find(|leg| leg.leg_id == leg_id)
    };
    let Some(leg) = leg else { return };
    if let (None, Some(zone), true) = (&leg.peer, zone, matched_client_txn) {
        leg.zone.get_or_insert_with(|| zone.as_ref().into());
    }
    if let SipMessage::Request(req) = message.as_ref() {
        let is_of_a_transaction = !matches!(*req.method(), Method::Ack | Method::Cancel);
        let elsewhere =
            is_of_a_transaction && config.home_index(leg.home.as_deref()) != Some(*home);
        if let Some(branch) = req.top_via().branch().filter(|_| elsewhere) {
            leg.note_elsewhere(branch, config.home_name(*home));
        }
    }
    let its = leg.peer.as_mut().filter(|its| Some(its.name.as_str()) == peer.as_deref());
    if let Some(its) = its {
        its.last_at = Some(*wrote_from);
    }
}

/// Whether `event` is a response from a trust zone that no transaction took, on the leg
/// `leg_id` of `call`, whose callee was not heard yet: nothing but a transaction tells
/// whether it is that callee's.
fn is_unheard(call: &Call, (event, matched_client_txn): (&CallEvent, bool), leg_id: &str) -> bool {
    let CallEvent::Sip { message, zone: Some(_), .. } = event else { return false };
    let is_answer = matches!(message.as_ref(), SipMessage::Response(_));
    let leg = call::helpers::find_leg(call, leg_id);
    is_answer && !matched_client_txn && leg.is_some_and(|leg| leg.with().is_none())
}
