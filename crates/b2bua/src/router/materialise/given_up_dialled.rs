//! The client INVITE transactions of a materialised call that are sent no more
//! and still have no final:
//! - a leg's dialling INVITE Timer B ended at a dead hop, held 64·T1 past it;
//! - this stack's own re-INVITE Timer B ended, held as long;
//! - a relayed re-INVITE settled for its originator, from 64·T1 past its first
//!   copy: Timer B ended it, unless its target rang, which the record does not
//!   hold. It is held as one that rang may live, until 64·T1 past its bound, so
//!   the CANCEL he is owed leaves on his next provisional, however late.
//!
//! Each waits for what its hop may still send: a provisional, which releases
//! the CANCEL held on it (RFC 3261 §9.1), or a late final. A non-2xx is ACKed
//! (§17.1.1.3). A 2xx to the settled relay is ACKed too (§13.2.2.4) and never
//! relayed, its target having rung or not: its originator holds a final. One to
//! this stack's own re-INVITE is owed nothing (RFC 6026 §7.2). None is in
//! flight: it brings no takeover of its own.

use call::{Call, Dialog, Leg, OutboundInvite};
use sip_message::header::same_branch;
use sip_txn::TxnSeed;

use super::seed_images::ImageReads;
use super::seeds::{dialled_seed, left_until, reinvite_seed, seeds_for, settled_past_timer_b};

/// One seed per INVITE of `call` sent no more at `now_ms` with no final, for
/// what is left of its hold (module doc).
pub(super) fn given_up_seeds(call: &Call, now_ms: i64, reads: &ImageReads) -> Vec<TxnSeed> {
    let dialled = call.b_legs.iter().filter_map(|leg| dialled(leg, now_ms, reads));
    let dialogs = std::iter::once(&call.a_leg).chain(&call.b_legs).flat_map(|l| l.dialogs.iter());
    dialled.chain(dialogs.filter_map(|d| reinvite(d, now_ms, reads))).collect()
}

/// Whether `call` holds at `now_ms`, for a provisional of its hop, the CANCEL
/// of an INVITE that left on `branch`: a re-INVITE's, in flight or sent no
/// more, or that of a dialling INVITE Timer B ended. No image is read for a
/// branch no INVITE of the call left on.
pub(in crate::router) fn holds_cancel_on(call: &Call, branch: &str, now_ms: i64) -> bool {
    let on_branch = |b: &str| same_branch(b, branch);
    let on_dialog = |l: &Leg, d: &Dialog| {
        call::helpers::sent_invite_image(l, d).is_some_and(|s| on_branch(&s.branch))
    };
    let legs = || std::iter::once(&call.a_leg).chain(&call.b_legs);
    let dialling =
        call.b_legs.iter().any(|l| l.dialled_sent().is_some_and(|s| on_branch(&s.branch)));
    if !dialling && !legs().any(|l| l.dialogs.iter().any(|d| on_dialog(l, d))) {
        return false;
    }
    let in_flight = if dialling { Vec::new() } else { seeds_for(call, now_ms) };
    let given_up = given_up_seeds(call, now_ms, &ImageReads::default());
    in_flight.iter().chain(&given_up).any(|seed| match seed {
        TxnSeed::ClientInvite { invite, cancel: Some(_), .. }
        | TxnSeed::ClientGivenUp { invite, cancel: Some(_), .. } => {
            invite.top_via().branch().is_some_and(on_branch)
        }
        _ => false,
    })
}

fn dialled(leg: &Leg, now_ms: i64, reads: &ImageReads) -> Option<TxnSeed> {
    let dialled = leg.outbound_invite().filter(|i| i.final_received.is_none())?;
    let bound_ms = left_past(dialled.timer_b_at_ms()?, now_ms)?;
    given_up(dialled_seed(leg, dialled, leg.invite.as_ref()?, reads)?, bound_ms, false)
}

/// The re-INVITE `dialog` last sent, held from the Timer B that ended it, its
/// record's end ([`call::helpers::end_invite_at_timer_b`]), or, settled for its
/// originator, until 64·T1 past its bound (module doc).
fn reinvite(dialog: &Dialog, now_ms: i64, reads: &ImageReads) -> Option<TxnSeed> {
    let record = dialog.sent_invite.as_ref()?;
    let ended = call::helpers::invite_round_ended(dialog, record.outbound_cseq);
    let bound_ms = if ended {
        left_past(record.deadline_ms?, now_ms)?
    } else if call::helpers::invite_awaits_final(dialog) && settled_past_timer_b(record, now_ms) {
        let ends_at = record.deadline_ms?.saturating_add(OutboundInvite::TIMER_B_MS);
        left_until(ends_at, i64::MAX, now_ms)?
    } else {
        return None;
    };
    given_up(reinvite_seed(record.sent.as_ref()?, record, reads)?, bound_ms, !ended)
}

/// What is left at `now_ms` of the hold that follows a Timer B fired at
/// `timer_b_at`; `None` before it and once it ended.
fn left_past(timer_b_at: i64, now_ms: i64) -> Option<u64> {
    let hold = OutboundInvite::TIMER_B_MS;
    (timer_b_at <= now_ms).then(|| left_until(timer_b_at.saturating_add(hold), hold, now_ms))?
}

fn given_up(seed: TxnSeed, bound_ms: u64, takes_2xx: bool) -> Option<TxnSeed> {
    match seed {
        TxnSeed::ClientInvite { invite, dest, cancel, .. } => {
            Some(TxnSeed::ClientGivenUp { invite, dest, cancel, bound_ms, takes_2xx })
        }
        _ => None,
    }
}
