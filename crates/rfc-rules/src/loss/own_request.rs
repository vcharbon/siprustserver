//! A side's own request refused: the refusal its peer owed a copy that loss
//! put behind a higher CSeq, or onto a dialog the peer had ended.

use super::facts::{Ident, LossFacts};
use super::Explanation;

/// **RFC 3261 §12.2.2, §17.1.2.2: a request its taker takes behind a higher
/// CSeq of its dialog is refused 500.** `request`, as its sender sent it, was
/// refused 500; `overtakers` are the requests of a higher CSeq on its dialog
/// its sender sent before the refusal arrived, each with the place of its
/// first departure. Explained where the taker took one of them before any copy
/// of `request`: a copy of `request` was lost, and its first copy taken left
/// after that overtaker's. Can't tell where a copy of `request` was lost, an
/// overtaker left, and the record states no copy of `request` taken: the
/// refusal answers one the record misses.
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
        let overtaker_copies = facts.copies_of(overtaker);
        let taken =
            if overtaker_copies.any() { overtaker_copies.first_taken() } else { Some(*first_sent) };
        taken.is_some_and(|taken| taken < request_taken)
    };
    Explanation::told(overtakers.iter().any(taken_first))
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
