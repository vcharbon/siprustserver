//! Where the transactions rebuilt from a call's record live and whom they are with
//! ([`seed`]): on the home of their leg and with its peer (ADR-0080, ADR-0087), as the
//! node that opened them had them. One that is of no leg here is not opened.

use call::{Call, Leg};
use sip_net::stream::PeerName;
use sip_net::PeerAt;
use sip_txn::{HomeId, HomedSeed, ServerTxnKey, TxnSeed};

use super::RouterCtx;
use crate::config::B2buaConfig;

/// Hand the layer `seeds`, transactions the record `call` names, each where its leg
/// lives; how many went in, `None` from a layer that is closed.
pub(super) async fn seed(ctx: &RouterCtx, call: &Call, seeds: Vec<TxnSeed>) -> Option<usize> {
    seed_over(ctx, call, seeds, None).await
}

/// [`seed`], in the place of the unanswered server transaction `over`.
pub(super) async fn seed_over(
    ctx: &RouterCtx,
    call: &Call,
    seeds: Vec<TxnSeed>,
    over: Option<ServerTxnKey>,
) -> Option<usize> {
    let place = |txn: TxnSeed| {
        let placed = placed(&ctx.config, call, txn);
        if placed.is_none() {
            tracing::warn!(call_ref = %call.call_ref,
                "a transaction of the record is of no leg on a home served here: not rebuilt");
        }
        placed
    };
    let seeds: Vec<HomedSeed> = seeds.into_iter().filter_map(place).collect();
    ctx.txn.seed_over(&call.call_ref, seeds, over).await.ok()
}

/// `txn` on the home its leg of `call` lives on under `config`, with that leg's peer.
/// `None` when `config` serves no such home, when the peer's name is none, or when no
/// leg is its on a node of several homes.
fn placed(config: &B2buaConfig, call: &Call, txn: TxnSeed) -> Option<HomedSeed> {
    let Some(leg) = leg_of(call, &txn) else {
        return (config.home_count() == 1).then(|| txn.into());
    };
    let home = config.home_index(leg.home.as_deref()).map(HomeId::new)?;
    let peer = match leg.peer.as_deref() {
        None => None,
        Some(peer) => Some(PeerAt { name: PeerName::new(&peer.name).ok()?, last_at: peer.last_at }),
    };
    Some(HomedSeed { txn, home, peer })
}

/// The leg of `call` that `txn` is of: the one it names, else the one that holds its
/// Call-ID and this stack's tag in it.
fn leg_of<'a>(call: &'a Call, txn: &TxnSeed) -> Option<&'a Leg> {
    let named = txn.leg_id().and_then(|leg_id| call::helpers::find_leg(call, &leg_id));
    named.or_else(|| {
        let (call_id, own_tag) = txn.dialog();
        call::helpers::leg_of_own_dialog(call, call_id, own_tag)
    })
}

#[cfg(test)]
#[path = "placed_seeds_tests.rs"]
mod tests;
