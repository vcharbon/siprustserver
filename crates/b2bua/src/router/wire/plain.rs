//! The way to the transaction layer of a build that gives no worker a relay:
//! the layer itself.

use call::Call;
use sip_txn::{HomedSeed, ServerTxnKey, TransactionLayer};

use crate::router::RouterCtx;

pub(crate) type Wire = TransactionLayer;

pub(in crate::router) type Toward<'a> = &'a TransactionLayer;

pub(in crate::router) fn toward<'a>(
    ctx: &'a RouterCtx,
    _: &'a Call,
    _: Option<&str>,
) -> Toward<'a> {
    &ctx.txn
}

/// Every message leaves: no worker of this build seals a key.
pub(in crate::router) fn may_leave(_: &Toward<'_>, _: &[u8]) -> bool {
    true
}

/// Nothing: every message leaves as it is.
pub(in crate::router) fn stand_in(_: &[u8]) -> Option<sip_message::SipResponse> {
    None
}

/// Hand the layer `seeds`, transactions of `call`, in the place of the
/// unanswered server transaction `over`; how many went in, `None` from a
/// layer that is closed.
pub(in crate::router) async fn seed_over(
    ctx: &RouterCtx,
    call: &Call,
    seeds: Vec<HomedSeed>,
    over: Option<ServerTxnKey>,
) -> Option<usize> {
    ctx.txn.seed_over(&call.call_ref, seeds, over).await.ok()
}

#[cfg(test)]
pub(in crate::router) fn sealing_none(txn: TransactionLayer) -> Wire {
    txn
}
