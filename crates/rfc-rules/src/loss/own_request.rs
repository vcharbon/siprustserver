//! A side's own request refused: the refusal its peer owed a copy that loss
//! put behind a higher CSeq, or onto a dialog the peer had ended; or left
//! unanswered, its 2xx lost as the dialog ended.

use super::facts::{Ident, LossFacts};
use super::Explanation;

/// **RFC 3261 §12.2.2, §17.1.2.2: a request its taker takes behind a higher
/// CSeq of its dialog is refused 500, and one it takes behind the dialog's
/// BYE 481.** `request`, as its sender sent it, was refused; `overtakers` are,
/// of the requests its sender's record holds before the refusal arrived,
/// those of a higher CSeq its sender sent (a 500) or the BYEs of its dialog,
/// sent or taken (a 481), each with the place of its first copy. Explained
/// where the taker held one of them before any copy of `request`: a copy of
/// `request` was lost, and its first copy taken left after that overtaker's.
/// Can't tell where a copy of `request` was lost, an overtaker left, and the
/// record states no copy of `request` taken: the refusal answers one the
/// record misses.
pub fn refused_out_of_order(
    facts: &LossFacts,
    request: &Ident,
    overtakers: &[(Ident, u64)],
) -> Explanation {
    let copies = facts.copies_of(request);
    if overtakers.is_empty() || !copies.any_lost() {
        return Explanation::NotExplained;
    }
    let Some(request_taken) = copies.first_taken() else {
        return Explanation::CannotTell;
    };
    let taken_first = |(overtaker, first_sent): &(Ident, u64)| {
        facts.first_taken_or(overtaker, *first_sent).is_some_and(|taken| taken < request_taken)
    };
    Explanation::told(overtakers.iter().any(taken_first))
}

/// The intervals between the copies of a 2xx to an INVITE, ms: T1 after the
/// first, doubling up to T2 (RFC 3261 §13.3.1.4, §17 Table 4).
const T1_MS: i64 = 500;
const T2_MS: i64 = 4_000;

/// **RFC 3261 §13.3.1.4: a 2xx to an INVITE goes again until its ACK.** A
/// re-INVITE drew no final its sender took; `lost_ms` are the instants, in
/// order, the loss model dropped the copies of its 2xx on their way to that
/// sender, `ended_ms` the one a BYE of its dialog crossed the sender, in ms on
/// one clock, since the loss facts state places and no time. Explained where
/// the BYE came before the copy after the last lost one was due: the dialog's
/// end, no silence of the peer, left the re-INVITE without its final.
pub fn unanswered_as_the_dialog_ended(lost_ms: &[i64], ended_ms: i64) -> Explanation {
    let Some(last) = lost_ms.last() else { return Explanation::NotExplained };
    let interval = (1..lost_ms.len()).fold(T1_MS, |interval, _| (2 * interval).min(T2_MS));
    Explanation::told(ended_ms < last + interval)
}

/// **RFC 3261 §12.2.2, §15.1.1: a request on a dialog its peer ended is
/// answered 481.** `request`, as its sender sent it at `sent_at` (its first
/// departure), was answered 481 at `answered_at`. Explained where a BYE on its
/// dialog, from its peer toward its sender, was lost at or before `sent_at`:
/// the peer had ended the dialog before the request left. Can't tell where
/// that BYE was lost after `sent_at` and before the 481 arrived: the request
/// may have reached the peer before the BYE left it.
pub fn refused_on_an_ended_dialog(
    facts: &LossFacts,
    request: &Ident,
    (sent_at, answered_at): (u64, u64),
) -> Explanation {
    let bye_lost = |within: &dyn Fn(u64) -> bool| {
        facts.lost(&request.dst, &request.src, |d| {
            d.ident.is_request("BYE") && d.ident.dialog() == request.dialog() && within(d.at)
        })
    };
    if bye_lost(&|at| at <= sent_at) {
        Explanation::Explained
    } else if bye_lost(&|at| at < answered_at) {
        Explanation::CannotTell
    } else {
        Explanation::NotExplained
    }
}
