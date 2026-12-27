//! The client INVITE transactions of a materialised call that Timer B ended:
//! a leg's dialling INVITE at a dead hop, and a re-INVITE its dialog's target
//! never answered. Sent no more, each is held 64·T1 past Timer B for what its
//! hop may still send, a provisional that releases the CANCEL held on it (RFC
//! 3261 §9.1) or a late final, a non-2xx ACKed (§17.1.1.3) and a 2xx owed
//! nothing (RFC 6026 §7.2). None is in flight: it brings no takeover of its
//! own.

use call::{Call, Dialog, Leg, OutboundInvite};
use sip_message::header::same_branch;
use sip_txn::TxnSeed;

use super::seed_images::ImageReads;
use super::seeds::{dialled_seed, left_until, reinvite_seed, seeds_for};

/// One seed per INVITE of `call` that Timer B left without a final, from its
/// Timer B on and for the hold that follows it.
pub(super) fn given_up_seeds(call: &Call, now_ms: i64, reads: &ImageReads) -> Vec<TxnSeed> {
    let dialled = call.b_legs.iter().filter_map(|leg| dialled(leg, now_ms, reads));
    let dialogs = std::iter::once(&call.a_leg).chain(&call.b_legs).flat_map(|l| l.dialogs.iter());
    dialled.chain(dialogs.filter_map(|d| reinvite(d, now_ms, reads))).collect()
}

/// Whether `call` holds at `now_ms`, for a provisional of its hop, the CANCEL
/// of an INVITE that left on `branch`: a re-INVITE's, in flight or ended, or
/// that of a dialling INVITE Timer B ended.
pub(in crate::router) fn holds_cancel_on(call: &Call, branch: &str, now_ms: i64) -> bool {
    let on_branch = |b: &str| same_branch(b, branch);
    let dialling =
        call.b_legs.iter().any(|l| l.dialled_sent().is_some_and(|s| on_branch(&s.branch)));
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
    given_up(dialled_seed(leg, dialled, leg.invite.as_ref()?, reads)?, bound_ms)
}

/// The re-INVITE `dialog` last sent, its record's end the Timer B that ended
/// it ([`call::helpers::end_invite_at_timer_b`]).
fn reinvite(dialog: &Dialog, now_ms: i64, reads: &ImageReads) -> Option<TxnSeed> {
    let record = dialog.sent_invite.as_ref()?;
    if !call::helpers::invite_round_ended(dialog, record.outbound_cseq) {
        return None;
    }
    let bound_ms = left_past(record.deadline_ms?, now_ms)?;
    given_up(reinvite_seed(record.sent.as_ref()?, record, reads)?, bound_ms)
}

/// What is left at `now_ms` of the hold that follows a Timer B fired at
/// `timer_b_at`; `None` before it and once it ended.
fn left_past(timer_b_at: i64, now_ms: i64) -> Option<u64> {
    let hold = OutboundInvite::TIMER_B_MS;
    (timer_b_at <= now_ms).then(|| left_until(timer_b_at.saturating_add(hold), hold, now_ms))?
}

fn given_up(seed: TxnSeed, bound_ms: u64) -> Option<TxnSeed> {
    match seed {
        TxnSeed::ClientInvite { invite, dest, cancel, .. } => {
            Some(TxnSeed::ClientGivenUp { invite, dest, cancel, bound_ms })
        }
        _ => None,
    }
}
