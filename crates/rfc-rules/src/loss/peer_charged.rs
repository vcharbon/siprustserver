//! A message a taker took, charged to its peer: the copies loss kept from the
//! taker, which make the peer's message read as out of order or out of place.

use std::collections::BTreeSet;

use super::facts::{Fate, Ident, LossFacts};
use super::Explanation;

/// **RFC 3261 §12.2.1.1: a UAC increments its dialog's CSeq by exactly one.**
/// The taker took from `emitter`, on `call_id`, a request of CSeq `cseq` after
/// the dialog had reached `prior`. Explained where every number between them
/// is the CSeq of a request of the emitter's that takes a number of its own,
/// lost toward the taker: the emitter sent each, and the taker's record holds
/// none of them.
pub fn cseq_gap(
    facts: &LossFacts,
    (emitter, taker): (&str, &str),
    call_id: &str,
    (prior, cseq): (u32, u32),
) -> Explanation {
    let width = cseq.saturating_sub(prior).saturating_sub(1);
    if width == 0 {
        return Explanation::NotExplained;
    }
    let lost: BTreeSet<u32> = facts
        .datagrams
        .iter()
        .filter(|d| {
            d.fate == Fate::Lost
                && d.ident.between(emitter, taker)
                && d.ident.call_id == call_id
                && d.ident.is_numbered_request()
                && prior < d.ident.cseq
                && d.ident.cseq < cseq
        })
        .map(|d| d.ident.cseq)
        .collect();
    Explanation::told(u32::try_from(lost.len()).is_ok_and(|n| n == width))
}

/// **RFC 3261 §12.2.2, §17.1.2.2: a request whose CSeq is below its dialog's
/// is refused 500, unless it is a copy of one already taken.** The taker took
/// `request` from its emitter after a higher CSeq of its dialog had arrived at
/// `higher_at`. Explained where a copy of `request` (its transaction: branch,
/// CSeq, method) was lost toward the taker before `higher_at`: the emitter
/// sent it first, and loss put the copy taken behind the higher one.
pub fn cseq_backwards(facts: &LossFacts, request: &Ident, higher_at: u64) -> Explanation {
    Explanation::told(facts.lost(&request.src, &request.dst, |d| {
        d.ident.call_id == request.call_id
            && d.ident.kind == request.kind
            && d.ident.cseq == request.cseq
            && d.ident.branch == request.branch
            && d.at < higher_at
    }))
}

/// Where a dialog's end stands in the record a [`request_on_an_ended_dialog`]
/// reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogEnd {
    /// The request's sender learned of the end there: it sent the BYE or the
    /// final, or took it. Its own record states it.
    AtSender(u64),
    /// The taker sent the BYE or the final that ended the dialog, or took its
    /// peer's, there.
    AtTaker(u64),
}

impl DialogEnd {
    /// Where the end `end` states stands, a BYE or a non-2xx final to the
    /// initial INVITE (RFC 3261 §12.3), read at the taker of a request on its
    /// dialog, `seen_at` the place of the copy of `end` the taker met first
    /// where the record states none. The request's sender sent `end`
    /// (`by_sender`): it knew of the end from the first copy it sent, lost or
    /// not. The taker sent it: the sender learned of the end at the first
    /// copy that reached it, at `seen_at` where the record states none that
    /// did.
    pub fn of_end(facts: &LossFacts, end: &Ident, by_sender: bool, seen_at: u64) -> DialogEnd {
        if by_sender {
            let first = facts.copies_of(end).first().map_or(seen_at, |d| d.at.min(seen_at));
            DialogEnd::AtSender(first)
        } else {
            DialogEnd::AtTaker(facts.first_taken_or(end, seen_at).unwrap_or(seen_at))
        }
    }
}

/// **RFC 3261 §15.1.1, §12.3, §12.2.2: once a BYE or a non-2xx final ends a
/// dialog, no request is sent on it.** The taker took `request` on a dialog a
/// BYE or a final had ended at `end`.
/// Explained where the first copy of `request` was lost and left before its
/// sender learned of the end: the copy taken is a re-send of a request sent in
/// time. Read at the taker, a first copy lost after `end` can't tell: the
/// sender may have sent it before the end reached it.
pub fn request_on_an_ended_dialog(
    facts: &LossFacts,
    request: &Ident,
    end: DialogEnd,
) -> Explanation {
    let copies = facts.copies_of(request);
    let Some(first) = copies.first().filter(|d| d.fate == Fate::Lost) else {
        return Explanation::NotExplained;
    };
    match end {
        DialogEnd::AtSender(at) => Explanation::told(first.at < at),
        DialogEnd::AtTaker(at) if first.at < at => Explanation::Explained,
        DialogEnd::AtTaker(_) => Explanation::CannotTell,
    }
}

/// **RFC 3261 §14.1, RFC 6026 §7.1: no re-INVITE while an INVITE of the
/// dialog is in progress; an accepted INVITE is in progress until its ACK
/// leaves.** The taker took a re-INVITE at `arrived_at` while `prior`, the
/// INVITE it took from the same sender, stood accepted in its record.
/// Explained where the sender's ACK to `prior`'s 2xx was lost toward the
/// taker before `arrived_at`: the sender had ended the transaction.
pub fn re_invite_over_a_lost_ack(facts: &LossFacts, prior: &Ident, arrived_at: u64) -> Explanation {
    Explanation::told(facts.lost(&prior.src, &prior.dst, |d| {
        d.ident.is_request("ACK")
            && d.ident.call_id == prior.call_id
            && d.ident.cseq == prior.cseq
            && d.ident.from_tag == prior.from_tag
            && d.at < arrived_at
    }))
}

/// **RFC 3261 §12.1.1, §17.2.1: the responses of one server transaction carry
/// one To tag.** The taker holds a final from `emitter`, on `call_id`, whose To
/// tag `final_tag` no provisional it took carried. Explained where a
/// provisional above 100 carrying that tag was lost toward the taker: the
/// emitter showed the tag first.
pub fn final_tag_of_a_lost_provisional(
    facts: &LossFacts,
    (emitter, taker): (&str, &str),
    call_id: &str,
    final_tag: &str,
) -> Explanation {
    Explanation::told(facts.lost(emitter, taker, |d| {
        d.ident.call_id == call_id
            && d.ident.status().is_some_and(|s| (101..200).contains(&s))
            && d.ident.to_tag.as_deref() == Some(final_tag)
    }))
}

/// **RFC 3262 §3: no new reliable provisional after the final; its
/// retransmission is not a new one.** The taker first holds `stray`, a
/// reliable provisional of RSeq `rseq`, after the final. Explained where a
/// copy of that RSeq on the same early dialog was lost toward the taker: the
/// copy it took is a retransmission of one sent before.
pub fn reliable_1xx_retransmitted_over_a_loss(
    facts: &LossFacts,
    stray: &Ident,
    rseq: u64,
) -> Explanation {
    Explanation::told(facts.lost(&stray.src, &stray.dst, |d| {
        d.ident.call_id == stray.call_id
            && d.ident.cseq == stray.cseq
            && d.ident.to_tag == stray.to_tag
            && d.ident.rseq == Some(rseq)
    }))
}
