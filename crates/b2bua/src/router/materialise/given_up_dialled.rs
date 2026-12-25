//! The client INVITE transactions of a materialised call that Timer B ended at
//! a dead hop: sent no more, each is held 64·T1 past Timer B for what the hop
//! may still send, a provisional that releases the CANCEL held on it (RFC 3261
//! §9.1) or a late final. None is in flight: it brings no takeover of its own.

use call::{Call, Leg, OutboundInvite};
use sip_message::header::same_branch;
use sip_txn::TxnSeed;

use super::seed_images::ImageReads;
use super::seeds::{dialled_seed, left_until};

/// One seed per leg of `call` whose dialling INVITE a dead hop left without a
/// final, from its Timer B on and for the hold that follows it.
pub(super) fn given_up_seeds(call: &Call, now_ms: i64, reads: &ImageReads) -> Vec<TxnSeed> {
    call.b_legs.iter().filter_map(|leg| seed(leg, now_ms, reads)).collect()
}

/// Whether `call` holds at `now_ms` the CANCEL of an ended dialling INVITE
/// that left on `branch`, for a provisional of its hop.
pub(in crate::router) fn holds_cancel_on(call: &Call, branch: &str, now_ms: i64) -> bool {
    given_up_seeds(call, now_ms, &ImageReads::default()).iter().any(|seed| match seed {
        TxnSeed::ClientGivenUp { invite, cancel: Some(_), .. } => {
            invite.top_via().branch().is_some_and(|b| same_branch(b, branch))
        }
        _ => false,
    })
}

fn seed(leg: &Leg, now_ms: i64, reads: &ImageReads) -> Option<TxnSeed> {
    let dialled = leg.outbound_invite().filter(|i| i.final_received.is_none())?;
    let timer_b_at = dialled.timer_b_at_ms().filter(|at| *at <= now_ms)?;
    let hold = OutboundInvite::TIMER_B_MS;
    let bound_ms = left_until(timer_b_at.saturating_add(hold), hold, now_ms)?;
    match dialled_seed(leg, dialled, leg.invite.as_ref()?, reads)? {
        TxnSeed::ClientInvite { invite, dest, cancel, .. } => {
            Some(TxnSeed::ClientGivenUp { invite, dest, cancel, bound_ms })
        }
        _ => None,
    }
}
