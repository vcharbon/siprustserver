//! The final an ended call may still owe its caller (ADR-0055 §3): a turn
//! that ends the call with the non-2xx it answers her INVITE with writes the
//! ended body before that final leaves, and deletes the call once it left. A
//! node that meets the ended body with no live copy of the call, or with a
//! parked one, which holds no transaction — the backup at a departure or a dead
//! verdict, a primary at its reclaim or at a backup's reverse flush — cannot
//! tell whether it left, so it sends it again on a Completed server transaction
//! that repeats it until her ACK (RFC 3261 §17.2.1); a copy that did reach her
//! draws only her re-ACK. The ACK of a callee's non-2xx may have died held with
//! the node too: each copy of that final the callee repeats is ACKed
//! (`materialise::rejected_dialled`).

use std::sync::Arc;

use call::Call;
use sip_txn::{ServerTxnKey, TxnSeed};

use super::materialise::{caller_invite_key, rejected_dialled_seeds, rejected_seed};
use super::RouterCtx;

/// Hand the layer the finals `call` may still owe its caller, if any.
pub(super) async fn deliver(ctx: &Arc<RouterCtx>, call_ref: &str, call: &Call) {
    deliver_over(ctx, call_ref, call, None).await;
}

/// [`deliver`] for a call parked here: this node held no transaction for its
/// caller, and one a copy of her INVITE opened gives way to her final's.
pub(super) async fn deliver_parked(ctx: &Arc<RouterCtx>, call_ref: &str, call: &Call) {
    deliver_over(ctx, call_ref, call, caller_invite_key(call)).await;
}

async fn deliver_over(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    call: &Call,
    over: Option<ServerTxnKey>,
) {
    let seeds = owed_finals(call, ctx.clock.now_ms());
    if !seeds.is_empty() {
        let _ = ctx.txn.seed_over(call_ref, seeds, over).await;
    }
}

/// What is left at `now_ms` of a Timer H started as `call` ended, in ms;
/// `None` once it ran out, or for a call whose record states no end.
pub(super) fn timer_h_left(call: &Call, now_ms: i64) -> Option<u64> {
    let timer_h = i64::try_from(sip_txn::timers::TIMER_H).unwrap_or(i64::MAX);
    let ended_at = call.termination.as_ref()?.at_ms;
    u64::try_from(ended_at.saturating_add(timer_h).saturating_sub(now_ms)).ok().filter(|ms| *ms > 0)
}

/// The finals the ended `call` may still owe its caller at `now_ms`: the
/// non-2xx her INVITE was answered with, within Timer H of the call's end;
/// and the ACKs it may still owe a callee's non-2xx.
fn owed_finals(call: &Call, now_ms: i64) -> Vec<TxnSeed> {
    let Some(left) = timer_h_left(call, now_ms) else { return Vec::new() };
    let mut seeds: Vec<TxnSeed> = rejected_seed(&call.a_leg)
        .map(|seed| match seed {
            TxnSeed::ServerRejected { response, dest, leg_id, .. } => {
                TxnSeed::ServerRejected { response, dest, leg_id, bound_ms: Some(left) }
            }
            other => other,
        })
        .into_iter()
        .collect();
    seeds.extend(rejected_dialled_seeds(call, now_ms));
    seeds
}
