//! Where the transactions rebuilt from a call's record live and whom they are with
//! ([`seed`]): on the home of their leg, or the one of its realm their request came in on,
//! and with its peer (ADR-0080, ADR-0087), as the node that opened them had them, and what
//! the BYE of a late 2xx to one states. One that is of no leg here is not opened.

use b2bua_core::rules::crossed_cancel;
use call::{Call, Leg};
use sip_net::stream::{PeerName, TrustZone};
use sip_net::PeerAt;
use sip_txn::{HomeId, HomedSeed, SeededBye, ServerTxnKey, TxnSeed};

use super::RouterCtx;
use crate::config::B2buaConfig;

/// Hand the layer `seeds`, transactions the record `call` names, each where its leg
/// lives; how many went in, `None`, and none, where [`wire`](super::wire::seed_over) says.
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
        placed.map(|seed| HomedSeed { bye: seeded_bye(ctx, call, &seed.txn), ..seed })
    };
    let seeds: Vec<HomedSeed> = seeds.into_iter().filter_map(place).collect();
    super::wire::seed_over(ctx, call, seeds, over).await
}

/// `txn` on the home its leg of `call` lives on under `config`, a server one on that its
/// request came in on, with that leg's peer or
/// zone. `None` when `config` serves no such home, when the name of either is none, or when no
/// leg is its on a node of several homes.
fn placed(config: &B2buaConfig, call: &Call, txn: TxnSeed) -> Option<HomedSeed> {
    let Some(leg) = leg_of(call, &txn) else {
        return (config.home_count() == 1).then(|| txn.into());
    };
    let name = match txn.server_branch() {
        Some(branch) => leg.home_of(Some(branch)),
        None => leg.home.as_deref(),
    };
    let home = config.home_index(name).map(HomeId::new)?;
    let peer = match leg.peer.as_deref() {
        None => None,
        Some(peer) => Some(PeerAt {
            name: PeerName::new(&peer.name).ok()?,
            last_at: peer.last_at,
            or_on: Vec::new(),
        }),
    };
    let zone = leg.zone.as_deref().map(TrustZone::new).transpose().ok()?;
    Some(HomedSeed { txn, home, peer, zone, bye: SeededBye::default() })
}

/// What the BYE of a dialog a late 2xx to `txn` opens states, `txn` the INVITE that
/// dialled its leg of `call`: numbered above every request of this stack on that dialog
/// the record holds (RFC 3261 §12.2.1.1) and, that INVITE cancelled, the lines of the BYE
/// a turn of `call` ends it with. Any other transaction draws no such BYE.
fn seeded_bye(ctx: &RouterCtx, call: &Call, txn: &TxnSeed) -> SeededBye {
    let (TxnSeed::ClientInvite { invite, .. }
    | TxnSeed::ClientGivenUp { invite, .. }
    | TxnSeed::ClientRejected { invite, .. }) = txn
    else {
        return SeededBye::default();
    };
    let dialled = |leg: &&Leg| {
        leg.dialled_sent().is_some_and(|sent| invite.top_via().branch() == Some(&sent.branch))
    };
    let Some(leg) = leg_of(call, txn).filter(dialled) else { return SeededBye::default() };
    let dialled_cseq = i64::from(invite.cseq().seq());
    let spent = leg
        .dialogs
        .iter()
        .filter(|dialog| dialog.our_cseq > dialled_cseq)
        .filter_map(|dialog| Some((dialog.peer_tag.clone(), u32::try_from(dialog.our_cseq).ok()?)))
        .collect();
    if !leg.outbound_invite().is_some_and(|dialled| dialled.cancel_sent) {
        return SeededBye { spent, lines: Box::default() };
    }
    let lines = crossed_cancel::bye_lines(call, leg, &ctx.ending_config_of(call));
    SeededBye { spent, lines: lines.into() }
}

/// The leg of `call` that `txn` is of: the one it names, else the one that holds its
/// Call-ID and this stack's tag in it.
pub(super) fn leg_of<'a>(call: &'a Call, txn: &TxnSeed) -> Option<&'a Leg> {
    let named = txn.leg_id().and_then(|leg_id| call::helpers::find_leg(call, &leg_id));
    named.or_else(|| {
        let (call_id, own_tag) = txn.dialog();
        call::helpers::leg_of_own_dialog(call, call_id, own_tag)
    })
}

#[cfg(test)]
#[path = "placed_seeds_tests.rs"]
mod tests;
