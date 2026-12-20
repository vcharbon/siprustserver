//! An owed final the requester's record misses or holds as a 481: the
//! rejection lost on its way back, or a copy of the request that loss carried
//! past the dialog's end.

use super::facts::{Datagram, Ident, LossFacts};
use super::Explanation;

/// The header row a rejection owes: `Allow` on a 405 (RFC 3261 §8.2.1),
/// `Unsupported` on a 420 (§8.2.2.3), none on a 501 (§21.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owed {
    Allow,
    Unsupported,
    Nothing,
}

impl Owed {
    fn carried_by(self, d: &Datagram) -> bool {
        match self {
            Owed::Allow => d.marks.allow,
            Owed::Unsupported => d.marks.unsupported,
            Owed::Nothing => true,
        }
    }
}

/// **RFC 3261 §8.2.1, §8.2.2.3, §17.2.2: the UAS answers the request it
/// cannot serve with the rejection that names why, and re-sends it to each
/// copy.** `request`, as its requester sent it, owed a `status` final carrying
/// the `owed` row, and the requester's record holds no final. The UAS owes one
/// copy of that final, and one more for each copy of the request it takes
/// after the final's first copy: a copy taken before it, the transaction
/// absorbs. Explained where the copies of that final to the request's CSeq and
/// method lost from the UAS toward the requester outnumber the copies of the
/// request taken after the final's first copy.
pub fn owed_final_lost(
    facts: &LossFacts,
    request: &Ident,
    (status, owed): (u16, Owed),
) -> Explanation {
    let the_final = |d: &Datagram| {
        d.ident.status() == Some(status)
            && d.ident.call_id == request.call_id
            && d.ident.cseq == request.cseq
            && d.ident.cseq_method.eq_ignore_ascii_case(&request.cseq_method)
            && owed.carried_by(d)
    };
    let lost = facts.lost_count(&request.dst, &request.src, the_final);
    let first = facts.first_at(&request.dst, &request.src, the_final);
    let again = match (first, facts.taken(request)) {
        (Some(first), Some(copies)) => copies.into_iter().filter(|&at| at > first).count(),
        _ => 0,
    };
    Explanation::told(lost > again)
}

/// **RFC 3261 §12.2.2, §15.1.1: a request taken on a dialog its UAS holds
/// ended is answered 481.** `request`, as its requester sent it, owed a
/// rejection and was answered 481; `ended_by` is the BYE that ended its
/// dialog before the 481, with its place in the requester's message view
/// (sent or taken), `None` where there was none. The end's place is that of
/// the BYE's first copy taken: a copy of the requester's BYE lost on its way
/// to the UAS ends nothing. Explained where a copy of `request` was lost and
/// its first copy taken left after the end: the UAS took it on an ended
/// dialog. Can't tell where a copy was lost, the dialog ended before the 481,
/// and the record states no copy taken of the request or of the BYE: the 481
/// or the BYE's answer rests on a copy the record misses.
pub fn owed_final_answered_481(
    facts: &LossFacts,
    request: &Ident,
    ended_by: Option<&(Ident, u64)>,
) -> Explanation {
    let copies = facts.copies_of(request);
    let Some((bye, seen_at)) = ended_by.filter(|_| copies.any_lost()) else {
        return Explanation::NotExplained;
    };
    match (copies.first_taken(), facts.first_taken_or(bye, *seen_at)) {
        (Some(taken), Some(ended_at)) => Explanation::told(taken > ended_at),
        _ => Explanation::CannotTell,
    }
}
