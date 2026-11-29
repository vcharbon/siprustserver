//! An owed final the requester's record misses or holds as a 481: the
//! rejection lost on its way back, or a copy of the request that loss carried
//! past the dialog's end.

use super::facts::{Datagram, Ident, LossFacts};
use super::Explanation;

/// The header row a rejection owes: `Allow` on a 405 (RFC 3261 §8.2.1),
/// `Unsupported` on a 420 (§8.2.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owed {
    Allow,
    Unsupported,
}

impl Owed {
    fn carried_by(self, d: &Datagram) -> bool {
        match self {
            Owed::Allow => d.marks.allow,
            Owed::Unsupported => d.marks.unsupported,
        }
    }
}

/// **RFC 3261 §8.2.1, §8.2.2.3, §17.2.2: the UAS answers the request it
/// cannot serve with the rejection that names why, and re-sends it to each
/// copy.** `request`, as its requester sent it, owed a `status` final carrying
/// the `owed` row, and the requester's record holds no final. Explained where
/// a copy of that final to the request's CSeq and method, from the UAS toward
/// the requester, was lost: the UAS issued it, and its re-sent copy fell
/// outside the record.
pub fn owed_final_lost(
    facts: &LossFacts,
    request: &Ident,
    (status, owed): (u16, Owed),
) -> Explanation {
    Explanation::told(facts.lost(&request.dst, &request.src, |d| {
        d.ident.status() == Some(status)
            && d.ident.call_id == request.call_id
            && d.ident.cseq == request.cseq
            && d.ident.cseq_method.eq_ignore_ascii_case(&request.cseq_method)
            && owed.carried_by(d)
    }))
}

/// **RFC 3261 §12.2.2, §15.1.1: a request taken on a dialog its UAS holds
/// ended is answered 481.** `request`, as its requester sent it, owed a
/// rejection and was answered 481; `ended_at` places the BYE that ended its
/// dialog in the requester's record before the 481 (sent or taken), `None`
/// where there was none. Explained where a copy of `request` was lost and its
/// first copy taken left after `ended_at`: the UAS took it on an ended dialog.
/// Can't tell where a copy was lost, the dialog ended before the 481, and the
/// record states no copy taken: the 481 answers one the record misses.
pub fn owed_final_answered_481(
    facts: &LossFacts,
    request: &Ident,
    ended_at: Option<u64>,
) -> Explanation {
    let copies = facts.copies_of(request);
    let Some(ended_at) = ended_at.filter(|_| copies.any_lost()) else {
        return Explanation::NotExplained;
    };
    match copies.first_taken() {
        None => Explanation::CannotTell,
        Some(taken) => Explanation::told(taken > ended_at),
    }
}
