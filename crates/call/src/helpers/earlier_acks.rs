//! The ACKs a dialog keeps of the INVITEs it sent before its last
//! ([`InviteExchange::earlier_acks`], RFC 3261 §13.2.2.4), and their bounds
//! (ADR-0057 §10): [`EARLIER_ACKS_PER_DIALOG`] per dialog, newest first; an
//! older one is dropped once past [`crate::model::EARLIER_ACK_WINDOW_MS`], and past
//! [`EARLIER_ACKS_PER_CALL`] older ones in the call the oldest go first. A
//! dialog's newest stays: it is the record of the INVITE before its last.

use std::collections::BTreeSet;

use crate::model::{
    Call, EarlierAck, InviteExchange, RequestRecord, EARLIER_ACKS_PER_CALL, EARLIER_ACKS_PER_DIALOG,
};

/// The earlier ACK `x`, a dialog's last INVITE's exchange, keeps for the 2xx
/// to the INVITE numbered `cseq`.
pub fn earlier_ack(x: &InviteExchange, cseq: i64) -> Option<&EarlierAck> {
    x.earlier_acks.iter().find(|a| a.invite_cseq == cseq)
}

/// [`earlier_ack`], to update.
pub fn earlier_ack_mut(x: &mut InviteExchange, cseq: i64) -> Option<&mut EarlierAck> {
    x.earlier_acks.iter_mut().find(|a| a.invite_cseq == cseq)
}

/// The earlier ACKs an INVITE carrying `carried` keeps once it follows
/// `previous`, a dialog's last: the ACK `previous`'s 2xx drew, those
/// `previous` kept and `carried`, newest first by CSeq, each CSeq once, up to
/// [`EARLIER_ACKS_PER_DIALOG`]. Only an INVITE relay re-opened on top of a
/// round the record never held carries any.
pub(super) fn behind(
    previous: Option<&RequestRecord>,
    carried: Vec<EarlierAck>,
) -> Vec<EarlierAck> {
    let own = previous.and_then(EarlierAck::of);
    let kept = previous.and_then(|p| p.invite.as_ref()).map(|x| x.earlier_acks.iter().cloned());
    let mut acks: Vec<EarlierAck> = own.into_iter().chain(kept.into_iter().flatten()).collect();
    acks.extend(carried);
    acks.sort_by_key(|a| std::cmp::Reverse(a.invite_cseq));
    acks.dedup_by_key(|a| a.invite_cseq);
    acks.truncate(EARLIER_ACKS_PER_DIALOG);
    acks
}

/// Hold `call`'s earlier ACKs at `now_ms` to their bounds: every dialog's
/// older ones past their window dropped, then the oldest of the call's older
/// ones past [`EARLIER_ACKS_PER_CALL`], by the instant their ACK left.
pub(super) fn bound(call: &mut Call, now_ms: i64) {
    for x in exchanges_mut(call) {
        let mut position = 0;
        x.earlier_acks.retain(|a| {
            let keep = position == 0 || a.answers_at(now_ms);
            position += 1;
            keep
        });
    }
    let mut older: Vec<(i64, usize, usize)> = exchanges_mut(call)
        .enumerate()
        .flat_map(|(n, x)| {
            x.earlier_acks.iter().enumerate().skip(1).map(move |(p, a)| (a.acked_at_ms, n, p))
        })
        .collect();
    let excess = older.len().saturating_sub(EARLIER_ACKS_PER_CALL);
    if excess == 0 {
        return;
    }
    older.sort_unstable();
    let dropped: BTreeSet<(usize, usize)> =
        older.iter().take(excess).map(|&(_, n, p)| (n, p)).collect();
    for (n, x) in exchanges_mut(call).enumerate() {
        let mut position = 0;
        x.earlier_acks.retain(|_| {
            let keep = !dropped.contains(&(n, position));
            position += 1;
            keep
        });
    }
}

/// The exchange of every dialog's last INVITE in `call`, in record order.
fn exchanges_mut(call: &mut Call) -> impl Iterator<Item = &mut InviteExchange> {
    std::iter::once(&mut call.a_leg)
        .chain(call.b_legs.iter_mut())
        .flat_map(|leg| leg.dialogs.iter_mut())
        .filter_map(super::sent_exchange_mut)
}
