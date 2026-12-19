//! The ACKs a takeover sends at the seed: each dialog's ACK of the 2xx its
//! last INVITE took, as the record holds it. The turn that sent it may have
//! been applied at the backup while its effects died with the node that took
//! it (ADR-0055 §3), so the answerer may still await it, repeating its 2xx to
//! the dead node until the proxy reads it dead (RFC 3261 §13.3.1.4). Sent
//! before anything the copy sends on the dialog, a BYE's resend included, so
//! the peer sees its 2xx acknowledged before a later request (§13.2.2.4,
//! §14.1), and only within 64·T1 of the turn that composed it: past that the
//! answerer's INVITE server transaction is over. A repeat inside the window is
//! the answerer's to absorb, whichever takeover sends it.

use crate::effects::{OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance};
use call::{Call, Dialog, DialogState, EndingBy, InviteExchange, Leg};
use sip_retransmit::timers::T1;

use super::{Origin, Trigger};

/// How long after the turn that composed it a takeover sends an ACK again:
/// 64·T1, the answerer's 2xx ladder (RFC 3261 §13.3.1.4).
#[expect(clippy::cast_possible_wrap, reason = "a const: 64·T1 fits an i64")]
const WINDOW_MS: i64 = 64 * T1 as i64;

/// The ACK of every dialog of `call` that may still await it at `now_ms`,
/// each a repeat of the datagram that left: the dialog is confirmed, or a BYE
/// of its own or its release as a late fork ends it (the ACK leaves ahead of
/// that BYE's resend), its last INVITE took a 2xx this side ACKed within
/// 64·T1, and `trigger` is no copy of that 2xx, which the rules re-ACK. A
/// takeover's alone: a reclaim's record may be behind what a takeover copy
/// sent (ADR-0055 §8).
pub(super) fn owed_acks(
    call: &Call,
    origin: Origin,
    now_ms: i64,
    trigger: &Trigger,
) -> Vec<OutboundSipEffect> {
    if !matches!(origin, Origin::Takeover) {
        return Vec::new();
    }
    std::iter::once(&call.a_leg)
        .chain(call.b_legs.iter())
        .flat_map(|leg| {
            leg.dialogs
                .iter()
                .filter(|d| awaits_ack(d))
                .filter(|d| !trigger.is_2xx_copy_of(&leg.call_id, d))
                .filter_map(call::helpers::sent_exchange)
                .filter(|x| within_window(x, now_ms))
                .filter_map(move |x| repeat(leg, x))
        })
        .collect()
}

/// Whether `d` is a dialog whose answerer may still await the ACK of its
/// 2xx: confirmed, ending on a BYE of this side's, or let go as a late fork
/// (§13.2.2.4).
fn awaits_ack(d: &Dialog) -> bool {
    matches!(
        d.state,
        DialogState::Confirmed | DialogState::Ending(EndingBy::Bye) | DialogState::Retired
    )
}

/// Whether `x` holds the ACK of a 2xx, composed within 64·T1 of `now_ms`:
/// the ACK's branch marks it the ACK of a 2xx, never of a refusal.
fn within_window(x: &InviteExchange, now_ms: i64) -> bool {
    x.ack_branch.is_some()
        && x.emitted_ack_at_ms.is_some_and(|at| now_ms.saturating_sub(at) <= WINDOW_MS)
}

/// The repeat of the ACK `x` keeps toward `leg`: its bytes, to where they
/// went, past every transaction.
fn repeat(leg: &Leg, x: &InviteExchange) -> Option<OutboundSipEffect> {
    let ack = x.emitted_ack.as_ref()?;
    let (_, (host, port)) = ack.wire();
    Some(OutboundSipEffect {
        body: OutboundBody::Datagram(ack.clone()),
        mode: OutboundTxnMode::Raw,
        destination: (host.to_string(), port),
        label: format!("ACK (owed at the takeover) → {}", leg.leg_id),
        leg_id: Some(leg.leg_id.clone()),
        provenance: Provenance::Authored,
    })
}

#[cfg(test)]
mod tests;
