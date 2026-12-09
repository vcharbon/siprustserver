//! A message sent again after its first copy was lost: the taker's record
//! holds it where the copy that reached it arrived, not where its sender
//! first sent it.

use super::facts::{Ident, LossFacts};
use super::Explanation;

/// **RFC 3261 §17.2.1, §17.2.2: a message its sender sends again stands where
/// it first left.** The taker's view holds `resent` after a message placed at
/// `after_at`. Explained where a copy of `resent` (its transaction and To-tag)
/// was lost toward the taker before `after_at`: the sender sent it first, and
/// loss put the copy taken behind the later message.
pub fn sent_before_over_a_loss(facts: &LossFacts, resent: &Ident, after_at: u64) -> Explanation {
    Explanation::told(facts.lost(&resent.src, &resent.dst, |d| {
        d.ident.call_id == resent.call_id
            && d.ident.kind == resent.kind
            && d.ident.cseq == resent.cseq
            && d.ident.cseq_method.eq_ignore_ascii_case(&resent.cseq_method)
            && d.ident.branch == resent.branch
            && d.ident.to_tag == resent.to_tag
            && d.at < after_at
    }))
}
